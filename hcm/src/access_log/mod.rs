//! The connection manager's access logs: the file, stdout and stderr loggers, and the gRPC ones.

pub mod filter;
pub mod grpc;
pub mod http_grpc;
pub mod open_telemetry;

use crate::format::{Context, Format, Formatter};
use envoy_types::pb::envoy::config::accesslog::v3::access_log::ConfigType;
use envoy_types::pb::envoy::config::accesslog::v3::AccessLog as AccessLogConfig;
use envoy_types::pb::envoy::extensions::access_loggers::file::v3::file_access_log::AccessLogFormat;
use envoy_types::pb::envoy::extensions::access_loggers::file::v3::FileAccessLog;
use envoy_types::pb::envoy::extensions::access_loggers::grpc::v3::{
  HttpGrpcAccessLogConfig,
  TcpGrpcAccessLogConfig,
};
use envoy_types::pb::envoy::extensions::access_loggers::open_telemetry::v3 as otel;
use envoy_types::pb::envoy::extensions::access_loggers::stream::v3::{
  stderr_access_log,
  stdout_access_log,
  StderrAccessLog,
  StdoutAccessLog,
};
use filter::Filter;
use otel::OpenTelemetryAccessLogConfig;
use prost::{Message, Name};
use std::cell::Cell;
use std::collections::HashMap;
use std::io::Write;
use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex, OnceLock, Weak};

/// `DEFAULT_FORMAT` of `HttpFormatterContext`.
pub const DEFAULT_FORMAT: &str =
  "[%START_TIME%] \"%REQUEST_HEADER(:METHOD)% %REQUEST_HEADER(X-ENVOY-ORIGINAL-PATH?:PATH)% \
   %PROTOCOL%\" %RESPONSE_CODE% %RESPONSE_FLAGS% %BYTES_RECEIVED% %BYTES_SENT% %DURATION% \
   %RESPONSE_HEADER(X-ENVOY-UPSTREAM-SERVICE-TIME)% \"%REQUEST_HEADER(X-FORWARDED-FOR)%\" \
   \"%REQUEST_HEADER(USER-AGENT)%\" \"%REQUEST_HEADER(X-REQUEST-ID)%\" \
   \"%REQUEST_HEADER(:AUTHORITY)%\" \"%UPSTREAM_HOST%\"\n";

/// Where a logger writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Destination {
  File(PathBuf),
  Stdout,
  Stderr,
}

/// What a logger writes, and where.
#[derive(Debug, Clone, PartialEq)]
pub enum Output {
  Text(Formatter, Destination),
  HttpGrpc(Box<HttpGrpcAccessLogConfig>),
  TcpGrpc(Box<TcpGrpcAccessLogConfig>),
  OpenTelemetry(Box<OpenTelemetryAccessLogConfig>, open_telemetry::Newer),
}

/// An entry of `access_log`.
pub struct AccessLog {
  filter: Option<Filter>,
  output: Written,
}

enum Written {
  Text(Formatter, Sink),
  Grpc(http_grpc::GrpcLog),
  OpenTelemetry(open_telemetry::OpenTelemetry),
}

impl std::fmt::Debug for AccessLog {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("AccessLog")
      .field("filter", &self.filter)
      .finish_non_exhaustive()
  }
}

impl AccessLog {
  /// Checks the configuration and opens where the logger writes, with the configuration's
  /// threads for a gRPC logger.
  pub fn new(config: &AccessLogConfig) -> Result<Self, String> {
    let (filter, output) = parse(config)?;
    let output = match output {
      Output::Text(formatter, destination) => Written::Text(formatter, Sink::open(&destination)?),
      Output::HttpGrpc(_) | Output::TcpGrpc(_) | Output::OpenTelemetry(..) => {
        let Some(threads) = crate::config_env::threads() else {
          return Err(format!(
            "access log '{}' needs the threads of the network filter's configuration",
            config.name
          ));
        };
        match output {
          Output::HttpGrpc(c) => Written::Grpc(http_grpc::GrpcLog::http(&c, threads)?),
          Output::TcpGrpc(c) => Written::Grpc(http_grpc::GrpcLog::tcp(&c, threads)?),
          Output::OpenTelemetry(c, newer) => {
            Written::OpenTelemetry(open_telemetry::OpenTelemetry::new(&c, &newer, threads)?)
          },
          Output::Text(..) => unreachable!(),
        }
      },
    };
    Ok(Self { filter, output })
  }

  /// A logger that writes to `sink`, for tests.
  #[cfg(test)]
  pub fn with_sink(config: &AccessLogConfig, sink: Arc<Mutex<Vec<u8>>>) -> Result<Self, String> {
    let (filter, output) = parse(config)?;
    let Output::Text(formatter, _) = output else {
      return Err("not a text logger".to_string());
    };
    Ok(Self {
      filter,
      output: Written::Text(formatter, Sink::Memory(sink)),
    })
  }

  /// The batches of a gRPC logger.
  pub fn grpc_logger(&self) -> Option<&Arc<grpc::Logger>> {
    match &self.output {
      Written::Grpc(l) => Some(l.logger()),
      Written::OpenTelemetry(l) => Some(l.logger()),
      Written::Text(..) => None,
    }
  }

  /// `AccessLog::InstanceSharedPtr::log`: writes the line if the filter lets it through.
  pub fn log(&self, ctx: &Context, random: &mut dyn FnMut() -> u64) {
    if self
      .filter
      .as_ref()
      .is_some_and(|f| !f.evaluate(ctx, random))
    {
      return;
    }
    match &self.output {
      Written::Text(formatter, sink) => {
        let mut line = spare_line();
        formatter.format_into(ctx, &mut line);
        sink.write(line);
      },
      Written::Grpc(l) => l.log(ctx),
      Written::OpenTelemetry(l) => l.log(ctx),
    }
  }
}

/// The most buffers of lines a thread keeps for its next lines.
const SPARE_LINES: usize = 1024;

/// The most a line's buffer keeps when it goes back to its thread.
const SPARE_CAPACITY: usize = 16 * 1024;

thread_local! {
  /// The buffers of this thread's lines that the writers wrote, for its next lines.
  static SPARE: (Sender<Vec<u8>>, Receiver<Vec<u8>>) = channel();
  /// The buffers of this thread's lines that are not dropped: being formatted, written or spare.
  static LINES: Cell<usize> = const { Cell::new(0) };
}

/// An empty buffer for a line: one of an earlier line, unless there is none. A thread whose lines
/// waited for a slow disk keeps fewer buffers once they are written.
fn spare_line() -> Vec<u8> {
  SPARE.with(|(_, spare)| {
    let line = spare.try_recv().ok();
    if LINES.get() > SPARE_LINES && spare.try_recv().is_ok() {
      LINES.set(LINES.get() - 1);
    }
    line.unwrap_or_else(|| {
      LINES.set(LINES.get() + 1);
      Vec::new()
    })
  })
}

/// Where the writer gives back a line's buffer once it took the line.
fn spare_sender() -> Sender<Vec<u8>> {
  SPARE.with(|(back, _)| back.clone())
}

/// Checks an `access_log` entry without opening anything.
pub fn parse(config: &AccessLogConfig) -> Result<(Option<Filter>, Output), String> {
  let filter = config.filter.as_ref().map(Filter::new).transpose()?;
  let Some(ConfigType::TypedConfig(any)) = &config.config_type else {
    return Err(format!("access log '{}' has no typed_config", config.name));
  };
  let decode_error = |e: prost::DecodeError| format!("invalid {}: {e}", any.type_url);
  let default = || Format::parse(DEFAULT_FORMAT, false).map(Formatter::Text);
  let output = match any.type_url.as_str() {
    t if t == FileAccessLog::type_url() => {
      let c = FileAccessLog::decode(&any.value[..]).map_err(decode_error)?;
      if c.path.is_empty() {
        return Err("FileAccessLog path must not be empty".to_string());
      }
      crate::deprecated::file_access_log(&c)?;
      let formatter = match &c.access_log_format {
        Some(AccessLogFormat::LogFormat(f)) => Formatter::new(f)?,
        _ => default()?,
      };
      Output::Text(formatter, Destination::File(PathBuf::from(c.path)))
    },
    t if t == StdoutAccessLog::type_url() => {
      let c = StdoutAccessLog::decode(&any.value[..]).map_err(decode_error)?;
      let formatter = match &c.access_log_format {
        Some(stdout_access_log::AccessLogFormat::LogFormat(f)) => Formatter::new(f)?,
        _ => default()?,
      };
      Output::Text(formatter, Destination::Stdout)
    },
    t if t == StderrAccessLog::type_url() => {
      let c = StderrAccessLog::decode(&any.value[..]).map_err(decode_error)?;
      let formatter = match &c.access_log_format {
        Some(stderr_access_log::AccessLogFormat::LogFormat(f)) => Formatter::new(f)?,
        _ => default()?,
      };
      Output::Text(formatter, Destination::Stderr)
    },
    t if t == HttpGrpcAccessLogConfig::type_url() => {
      let c = HttpGrpcAccessLogConfig::decode(&any.value[..]).map_err(decode_error)?;
      http_grpc::check(&c)?;
      Output::HttpGrpc(Box::new(c))
    },
    t if t == TcpGrpcAccessLogConfig::type_url() => {
      let c = TcpGrpcAccessLogConfig::decode(&any.value[..]).map_err(decode_error)?;
      http_grpc::check_tcp(&c)?;
      Output::TcpGrpc(Box::new(c))
    },
    t if t == OpenTelemetryAccessLogConfig::type_url() => {
      let c = OpenTelemetryAccessLogConfig::decode(&any.value[..]).map_err(decode_error)?;
      let newer = open_telemetry::Newer::decode(&any.value[..]).map_err(decode_error)?;
      open_telemetry::check(&c)?;
      Output::OpenTelemetry(Box::new(c), newer)
    },
    t => {
      return Err(format!(
        "access log '{}' of type '{t}' is not supported yet",
        config.name
      ))
    },
  };
  Ok((filter, output))
}

/// Lines go to a thread that writes them, so that a stream never waits for the disk.
enum Sink {
  Writer(Arc<Writer>),
  #[cfg(test)]
  Memory(Arc<Mutex<Vec<u8>>>),
}

impl Sink {
  fn open(destination: &Destination) -> Result<Self, String> {
    static STDOUT: OnceLock<Arc<Writer>> = OnceLock::new();
    static STDERR: OnceLock<Arc<Writer>> = OnceLock::new();
    Ok(Self::Writer(match destination {
      Destination::Stdout => STDOUT
        .get_or_init(|| Writer::spawn(std::io::stdout()))
        .clone(),
      Destination::Stderr => STDERR
        .get_or_init(|| Writer::spawn(std::io::stderr()))
        .clone(),
      Destination::File(path) => Writer::file(path)?,
    }))
  }

  fn write(&self, line: Vec<u8>) {
    match self {
      Self::Writer(w) => {
        let _ = w.lines.send((line, spare_sender()));
      },
      #[cfg(test)]
      Self::Memory(m) => m.lock().unwrap().extend_from_slice(&line),
    }
  }
}

/// How long a writer lets lines gather while they keep coming.
const COALESCE: std::time::Duration = std::time::Duration::from_millis(5);

/// A line, and where its buffer goes back to once the writer took it.
type Line = (Vec<u8>, Sender<Vec<u8>>);

struct Writer {
  lines: Sender<Line>,
}

impl Writer {
  fn spawn(mut out: impl Write + Send + 'static) -> Arc<Self> {
    let (lines, rx) = channel::<Line>();
    let _ = std::thread::Builder::new()
      .name("hcm_v2_access_log".to_string())
      .spawn(move || {
        let mut buf = Vec::new();
        // Asleep until a line comes, which wakes the thread once. While lines keep coming it wakes
        // by itself, so that a stream's line does not cost a wake-up and a write of its own, as
        // Envoy's file flush thread keeps them for its interval.
        while let Ok(first) = rx.recv() {
          let mut next = Some(first);
          loop {
            while let Some((mut line, back)) = next.take().or_else(|| rx.try_recv().ok()) {
              buf.extend_from_slice(&line);
              line.clear();
              line.shrink_to(SPARE_CAPACITY);
              let _ = back.send(line);
            }
            let _ = out.write_all(&buf);
            let _ = out.flush();
            buf.clear();
            std::thread::sleep(COALESCE);
            next = rx.try_recv().ok();
            if next.is_none() {
              break;
            }
          }
        }
      });
    Arc::new(Self { lines })
  }

  /// `AccessLogManagerImpl::createAccessLog`: the loggers of a path share its file.
  fn file(path: &PathBuf) -> Result<Arc<Self>, String> {
    // A fuzz target's configurations come from its input, whose logs go nowhere.
    let null = PathBuf::from("/dev/null");
    let path = if cfg!(fuzzing) { &null } else { path };
    static FILES: OnceLock<Mutex<HashMap<PathBuf, Weak<Writer>>>> = OnceLock::new();
    let mut files = FILES.get_or_init(Mutex::default).lock().unwrap();
    files.retain(|_, w| w.strong_count() > 0);
    if let Some(w) = files.get(path).and_then(Weak::upgrade) {
      return Ok(w);
    }
    let file = std::fs::OpenOptions::new()
      .append(true)
      .create(true)
      .open(path)
      .map_err(|e| format!("unable to open file '{}': {e}", path.display()))?;
    let w = Self::spawn(file);
    files.insert(path.clone(), Arc::downgrade(&w));
    Ok(w)
  }
}

#[cfg(test)]
mod tests;
