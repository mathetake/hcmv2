//! Envoy's gRPC stats filter (`envoy.filters.http.grpc_stats`): counts the messages of gRPC and
//! Connect requests and of their responses, and how the requests end, in the stats of the route's
//! cluster, and gives the counts of messages to the filter state.

use crate::filter::{
  BodyKind,
  DataStatus,
  FilterCallbacks,
  GrpcStat,
  GrpcStatNames,
  HeaderKind,
  HeaderMap,
  HeadersStatus,
  HttpFilter,
  HttpFilterFactory,
  TrailersStatus,
};
use crate::filter_state::{LifeSpan, Object};
use crate::metadata;
use envoy_types::pb::envoy::extensions::filters::http::grpc_stats::v3 as proto;
use envoy_types::pb::google::protobuf::value::Kind;
use envoy_types::pb::google::protobuf::Struct;
use prost::Message;
use proto::filter_config::PerMethodStatSpecifier;
use proto::FilterConfig;
use std::collections::HashMap;
use std::sync::Arc;

pub const TYPE_URL: &str =
  "type.googleapis.com/envoy.extensions.filters.http.grpc_stats.v3.FilterConfig";

/// The filter state's key of the counts of messages.
const FILTER_STATE: &str = "envoy.filters.http.grpc_stats";
/// The flag of a Connect stream's last message, which tells how the stream ended.
const CONNECT_END_STREAM: u8 = 0b10;
/// How much of a Connect stream's last message is kept to read. Envoy keeps all of it.
const MAX_END_MESSAGE: usize = 1 << 20;

fn invalid(reason: &str) -> String {
  format!(
    "Proto constraint validation failed \
     (FilterConfigValidationError.IndividualMethodStatsAllowlist: embedded message failed \
     validation | caused by GrpcMethodListValidationError.Services[{reason}"
  )
}

/// The service and the method that name the stats of a request.
type Names = (Vec<u8>, Vec<u8>);

/// Which requests' stats are kept by service and method.
enum Methods {
  /// None's: all are counted together.
  None,
  /// Those of every method.
  All,
  /// Those of the listed services' methods, with the names their stats have.
  Listed(HashMap<Names, Names>),
}

struct Config {
  emit_filter_state: bool,
  upstream_stats: bool,
  replace_dots: bool,
  methods: Methods,
}

impl Config {
  fn new(c: &FilterConfig) -> Result<Self, String> {
    let replaced = |service: &str| match c.replace_dots_in_grpc_service_name {
      true => service.replace('.', "_"),
      false => service.to_string(),
    };
    let methods = match &c.per_method_stat_specifier {
      None => Methods::None,
      Some(PerMethodStatSpecifier::StatsForAllMethods(all)) if all.value => Methods::All,
      Some(PerMethodStatSpecifier::IndividualMethodStatsAllowlist(list)) => {
        let mut listed = HashMap::new();
        for (i, service) in list.services.iter().enumerate() {
          let fails = |field: &str, reason: &str| {
            invalid(&format!(
              "{i}]: embedded message failed validation | caused by \
               ServiceValidationError.{field}: {reason})"
            ))
          };
          if service.name.is_empty() {
            return Err(fails("Name", "value length must be at least 1 characters"));
          }
          if service.method_names.is_empty() {
            return Err(fails(
              "MethodNames",
              "value must contain at least 1 item(s)",
            ));
          }
          for method in &service.method_names {
            listed.insert(
              (
                service.name.clone().into_bytes(),
                method.clone().into_bytes(),
              ),
              (
                replaced(&service.name).into_bytes(),
                method.clone().into_bytes(),
              ),
            );
          }
        }
        Methods::Listed(listed)
      },
      Some(_) => Methods::None,
    };
    Ok(Self {
      emit_filter_state: c.emit_filter_state,
      upstream_stats: c.enable_upstream_stats,
      replace_dots: c.replace_dots_in_grpc_service_name,
      methods,
    })
  }
}

pub fn new_factory(config: &[u8]) -> Result<Box<dyn HttpFilterFactory>, String> {
  let config = FilterConfig::decode(config).map_err(|e| e.to_string())?;
  Ok(Box::new(Factory(Arc::new(Config::new(&config)?))))
}

struct Factory(Arc<Config>);

impl HttpFilterFactory for Factory {
  fn create(&self) -> Box<dyn HttpFilter> {
    Box::new(Filter {
      config: self.0.clone(),
      names: None,
      grpc_request: false,
      grpc_response: false,
      connect_unary: false,
      connect_streaming_request: false,
      connect_unary_request_body: false,
      connect_unary_response_body: false,
      request_frames: Frames::default(),
      response_frames: Frames::default(),
    })
  }
}

/// `Grpc::Common::hasGrpcContentType`: `application/grpc`, or with a `+` and a format.
fn is_grpc(h: &HeaderMap) -> bool {
  h.get(b"content-type")
    .and_then(|ct| ct.strip_prefix(b"application/grpc"))
    .is_some_and(|rest| rest.is_empty() || rest[0] == b'+')
}

/// `Grpc::Common::hasConnectStreamingContentType`.
fn is_connect_streaming(h: &HeaderMap) -> bool {
  h.get(b"content-type")
    .is_some_and(|ct| ct.starts_with(b"application/connect+"))
}

/// `Grpc::Common::resolveServiceAndMethod`: the two segments of a path that has just two.
pub(crate) fn service_and_method(path: &[u8]) -> Option<(&[u8], &[u8])> {
  let path = path.split(|&b| b == b'?').next().unwrap_or_default();
  let mut segments = path.split(|&b| b == b'/').filter(|s| !s.is_empty());
  let (service, method) = (segments.next()?, segments.next()?);
  segments.next().is_none().then_some((service, method))
}

/// What a Connect stream's last message told.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum ConnectEnd {
  /// There is none yet.
  #[default]
  None,
  /// It is being read.
  Reading,
  /// It tells of no error.
  Success,
  /// It tells of an error, or cannot be read.
  Failure,
}

/// `Grpc::FrameInspector`, and for a response `ResponseFrameCounter`: counts the messages in a
/// body as their frames start.
#[derive(Default)]
struct Frames {
  count: u64,
  /// How many bytes of a frame's five of flags and length are read.
  header: u8,
  length: u32,
  /// How much of the message is still to come.
  remaining: u32,
  connect_end: ConnectEnd,
  /// The last message of a Connect stream, as far as it is read.
  end_message: Vec<u8>,
}

impl Frames {
  /// Counts the frames that start in `data`, and returns how many did. `response` frames with
  /// Connect's end of stream flag are not messages: the first is read for how the stream ended,
  /// and nothing after it is counted.
  fn inspect(&mut self, data: &[u8], response: bool) -> u64 {
    let mut delta = 0;
    let mut data = data;
    while let Some((&byte, rest)) = data.split_first() {
      match self.header {
        0 => {
          if self.connect_end != ConnectEnd::None {
            break;
          }
          if response && byte & CONNECT_END_STREAM != 0 {
            self.connect_end = ConnectEnd::Reading;
          } else {
            self.count += 1;
            delta += 1;
          }
          self.header = 1;
          self.length = 0;
          data = rest;
        },
        1 ..= 4 => {
          self.length = self.length << 8 | u32::from(byte);
          self.header += 1;
          data = rest;
          if self.header == 5 {
            self.remaining = self.length;
            if self.remaining == 0 {
              self.end_frame();
            }
          }
        },
        _ => {
          let take = data.len().min(self.remaining as usize);
          if self.connect_end == ConnectEnd::Reading {
            let room = MAX_END_MESSAGE.saturating_sub(self.end_message.len());
            self.end_message.extend_from_slice(&data[.. take.min(room)]);
          }
          // `take` is at most `remaining`, which is a `u32`.
          self.remaining -= take as u32;
          data = &data[take ..];
          if self.remaining == 0 {
            self.end_frame();
          }
        },
      }
    }
    delta
  }

  /// `frameDataEnd`: the frame is whole.
  fn end_frame(&mut self) {
    self.header = 0;
    if self.connect_end != ConnectEnd::Reading {
      return;
    }
    let message = std::mem::take(&mut self.end_message);
    // The message is a JSON object, which has an `error` if the stream failed.
    let whole = message.len() == self.length as usize;
    self.connect_end = match serde_json::from_slice::<serde_json::Value>(&message) {
      Ok(serde_json::Value::Object(o)) if whole && !o.contains_key("error") => ConnectEnd::Success,
      _ => ConnectEnd::Failure,
    };
  }
}

struct Filter {
  config: Arc<Config>,
  /// What names the stats of the request, if its stats are kept.
  names: Option<Arc<GrpcStatNames>>,
  grpc_request: bool,
  grpc_response: bool,
  connect_unary: bool,
  connect_streaming_request: bool,
  connect_unary_request_body: bool,
  connect_unary_response_body: bool,
  request_frames: Frames,
  response_frames: Frames,
}

impl Filter {
  fn charge(&self, cb: &mut dyn FilterCallbacks, stat: GrpcStat) {
    if let Some(names) = &self.names {
      cb.charge_cluster_grpc_stat(names, false, stat);
    }
  }

  /// `maybeWriteFilterState`.
  fn write_filter_state(&self, cb: &mut dyn FilterCallbacks) {
    if !self.config.emit_filter_state {
      return;
    }
    let (requests, responses) = match self.connect_unary {
      true => (
        u64::from(self.connect_unary_request_body),
        u64::from(self.connect_unary_response_body),
      ),
      false => (self.request_frames.count, self.response_frames.count),
    };
    // As JSON, the object's message has its counts as strings, and not the ones that are 0.
    let counts = [
      ("request_message_count", "requestMessageCount", requests),
      ("response_message_count", "responseMessageCount", responses),
    ];
    let mut message = Struct::default();
    let mut json = Vec::new();
    for (name, json_name, count) in counts.into_iter().filter(|c| c.2 != 0) {
      let separator = if json.is_empty() { "{" } else { "," };
      json.extend_from_slice(format!("{separator}\"{json_name}\":\"{count}\"").as_bytes());
      message.fields.insert(
        name.to_string(),
        metadata::value(Kind::StringValue(count.to_string())),
      );
    }
    if json.is_empty() {
      json.push(b'{');
    }
    json.push(b'}');
    if let Some(state) = cb.filter_state_mut() {
      state.set(
        FILTER_STATE,
        Object::Message {
          plain: format!("{requests},{responses}").into_bytes(),
          json,
          value: metadata::value(Kind::StructValue(message)),
          proto: crate::pack(&crate::with(|o: &mut proto::FilterObject| {
            o.request_message_count = requests;
            o.response_message_count = responses;
          })),
        },
        LifeSpan::FilterChain,
      );
    }
  }

  /// `maybeChargeUpstreamStat`: the time from the end of the request to the end of the response.
  fn charge_upstream_time(&self, cb: &mut dyn FilterCallbacks) {
    if !self.config.upstream_stats || self.names.is_none() {
      return;
    }
    let timing = cb.stream_info().map(|i| i.timing);
    let sent_and_received = timing.and_then(|t| t.last_upstream_tx.zip(t.last_upstream_rx));
    if let Some((sent, received)) = sent_and_received {
      let ms = received.saturating_sub(sent) / 1_000_000;
      self.charge(cb, GrpcStat::UpstreamTime(ms));
    }
  }
}

impl HttpFilter for Filter {
  fn on_request_headers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    _end_stream: bool,
  ) -> HeadersStatus {
    let Some(h) = cb.headers(HeaderKind::RequestHeaders) else {
      return HeadersStatus::Continue;
    };
    let Some(path) = h.get(b":path") else {
      return HeadersStatus::Continue;
    };
    self.grpc_request = is_grpc(h);
    self.connect_unary = h.contains(b"connect-protocol-version");
    self.connect_streaming_request = is_connect_streaming(h);
    if !(self.grpc_request || self.connect_unary || self.connect_streaming_request) {
      return HeadersStatus::Continue;
    }
    // The stats of a path that does not name a service and a method are not kept.
    let Some((service, method)) = service_and_method(path) else {
      return HeadersStatus::Continue;
    };
    let (method, configured) = match &self.config.methods {
      Methods::None => (None, false),
      Methods::All => {
        let mut service = service.to_vec();
        if self.config.replace_dots {
          service
            .iter_mut()
            .filter(|b| **b == b'.')
            .for_each(|b| *b = b'_');
        }
        (Some((service, method.to_vec())), false)
      },
      Methods::Listed(listed) => {
        let listed = listed.get(&(service.to_vec(), method.to_vec())).cloned();
        let configured = listed.is_some();
        (listed, configured)
      },
    };
    if let Some(cluster) = cb.cluster_name().map(str::to_string) {
      self.names = Some(Arc::new(GrpcStatNames {
        cluster,
        method,
        configured,
      }));
    }
    HeadersStatus::Continue
  }

  fn on_request_body(&mut self, cb: &mut dyn FilterCallbacks, end_stream: bool) -> DataStatus {
    if self.grpc_request || self.connect_streaming_request {
      let delta = match cb.body(BodyKind::ReceivedRequest) {
        Some(data) => self.request_frames.inspect(data, false),
        None => 0,
      };
      if delta > 0 {
        self.write_filter_state(cb);
        self.charge(cb, GrpcStat::RequestMessages(delta));
      }
    } else if self.connect_unary && end_stream {
      self.connect_unary_request_body = true;
      self.write_filter_state(cb);
      self.charge(cb, GrpcStat::RequestMessages(1));
    }
    DataStatus::Continue
  }

  fn on_response_headers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    end_stream: bool,
  ) -> HeadersStatus {
    let Some(h) = cb.headers(HeaderKind::ResponseHeaders) else {
      return HeadersStatus::Continue;
    };
    let ok = h.get(b":status") == Some(b"200");
    let grpc_status = h.get(b"grpc-status").map(<[u8]>::to_vec);
    // `Grpc::Common::isGrpcResponseHeaders`: a response that is only headers needs a status.
    self.grpc_response = match end_stream {
      true => grpc_status.is_some(),
      false => ok && is_grpc(h),
    };
    let connect_streaming_response = ok && is_connect_streaming(h);
    if self.names.is_some() {
      if self.connect_unary {
        self.charge(cb, GrpcStat::Completed { success: ok });
      } else if let Some(status) = grpc_status.filter(|_| !connect_streaming_response) {
        self.charge(cb, GrpcStat::Status(status));
      }
      if end_stream {
        self.charge_upstream_time(cb);
      }
    }
    HeadersStatus::Continue
  }

  fn on_response_body(&mut self, cb: &mut dyn FilterCallbacks, end_stream: bool) -> DataStatus {
    if self.grpc_response || self.connect_streaming_request {
      let delta = match cb.body(BodyKind::ReceivedResponse) {
        Some(data) => self.response_frames.inspect(data, true),
        None => 0,
      };
      if delta > 0 {
        self.write_filter_state(cb);
        self.charge(cb, GrpcStat::ResponseMessages(delta));
      }
      if !self.grpc_response && end_stream && self.names.is_some() {
        let success = self.response_frames.connect_end == ConnectEnd::Success;
        self.charge(cb, GrpcStat::Completed { success });
        self.charge_upstream_time(cb);
      }
    } else if self.connect_unary && end_stream {
      self.connect_unary_response_body = true;
      self.write_filter_state(cb);
      self.charge(cb, GrpcStat::ResponseMessages(1));
      self.charge_upstream_time(cb);
    }
    DataStatus::Continue
  }

  fn on_response_trailers(&mut self, cb: &mut dyn FilterCallbacks) -> TrailersStatus {
    if self.grpc_request && self.names.is_some() {
      let status = cb
        .headers(HeaderKind::ResponseTrailers)
        .and_then(|t| t.get(b"grpc-status"))
        .map(<[u8]>::to_vec);
      if let Some(status) = status {
        self.charge(cb, GrpcStat::Status(status));
      }
      self.charge_upstream_time(cb);
    }
    TrailersStatus::Continue
  }
}

#[cfg(test)]
mod tests;
