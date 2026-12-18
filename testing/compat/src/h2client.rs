//! An HTTP/2 client with prior knowledge, which `h2` drives over a blocking socket.

use bytes::Bytes;
use h2::client::{Connection, ResponseFuture, SendRequest};
use h2::{RecvStream, SendStream};
use std::future::Future;
use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// A request the client sends on its own stream.
#[derive(Debug, Clone, Default)]
pub struct H2Request {
  pub method: String,
  pub path: String,
  pub authority: String,
  pub headers: Vec<(String, String)>,
  pub body: Vec<u8>,
  pub trailers: Vec<(String, String)>,
  /// Resets the stream once the request is sent.
  pub reset: bool,
  /// The `:protocol` of an extended `CONNECT`, which the request becomes once the server allows
  /// it.
  pub protocol: Option<String>,
  /// Keeps the request open after its body.
  pub keep_open: bool,
}

impl H2Request {
  pub fn get(path: &str) -> Self {
    Self {
      method: "GET".to_string(),
      path: path.to_string(),
      authority: "example.com".to_string(),
      ..Default::default()
    }
  }

  pub fn header(mut self, name: &str, value: &str) -> Self {
    self.headers.push((name.to_string(), value.to_string()));
    self
  }
}

#[derive(Default)]
pub(crate) struct Pipe {
  pub(crate) input: Vec<u8>,
  pub(crate) output: Vec<u8>,
  pub(crate) eof: bool,
}

#[derive(Clone, Default)]
pub(crate) struct MemIo(Arc<Mutex<Pipe>>);

impl MemIo {
  pub(crate) fn pipe(&self) -> std::sync::MutexGuard<'_, Pipe> {
    self.0.lock().unwrap_or_else(|e| e.into_inner())
  }
}

impl AsyncRead for MemIo {
  fn poll_read(
    self: Pin<&mut Self>,
    _: &mut Context<'_>,
    buf: &mut ReadBuf<'_>,
  ) -> Poll<std::io::Result<()>> {
    let mut p = self.pipe();
    if p.input.is_empty() {
      return if p.eof {
        Poll::Ready(Ok(()))
      } else {
        Poll::Pending
      };
    }
    let n = buf.remaining().min(p.input.len());
    buf.put_slice(&p.input[.. n]);
    p.input.drain(.. n);
    Poll::Ready(Ok(()))
  }
}

impl AsyncWrite for MemIo {
  fn poll_write(
    self: Pin<&mut Self>,
    _: &mut Context<'_>,
    buf: &[u8],
  ) -> Poll<std::io::Result<usize>> {
    self.pipe().output.extend_from_slice(buf);
    Poll::Ready(Ok(buf.len()))
  }

  fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
    Poll::Ready(Ok(()))
  }

  fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
    Poll::Ready(Ok(()))
  }
}

enum Exchange {
  Waiting(ResponseFuture),
  Body {
    rendered: String,
    body: RecvStream,
    data: Vec<u8>,
  },
  Done(String),
}

pub struct H2Client {
  conn: TcpStream,
  io: MemIo,
  send: Option<SendRequest<Bytes>>,
  connection: Option<Connection<MemIo, Bytes>>,
  /// How the connection ended, once it did.
  ended: Option<String>,
  /// Request streams kept open so that dropping them doesn't reset the stream.
  open: Vec<SendStream<Bytes>>,
  /// The client never opens its streams' windows again.
  hold: bool,
}

pub(crate) fn cx() -> Context<'static> {
  Context::from_waker(Waker::noop())
}

impl H2Client {
  pub fn new(conn: TcpStream) -> Self {
    Self::with_window(conn, None)
  }

  /// A client that gives each stream `window` bytes, if set, and never more.
  pub fn with_window(conn: TcpStream, window: Option<u32>) -> Self {
    let io = MemIo::default();
    let mut builder = h2::client::Builder::new();
    if let Some(w) = window {
      builder.initial_window_size(w);
    }
    let mut handshake = Box::pin(builder.handshake::<_, Bytes>(io.clone()));
    let Poll::Ready(Ok((send, connection))) = handshake.as_mut().poll(&mut cx()) else {
      panic!("the client handshake needs no peer");
    };
    let c = Self {
      conn,
      io,
      send: Some(send),
      connection: Some(connection),
      ended: None,
      open: Vec::new(),
      hold: window.is_some(),
    };
    // The preface goes with the first requests, so that the server reads them at once.
    c
  }

  /// Polls the connection and writes what it has for the server.
  fn drive(&mut self) {
    if let Some(c) = self.connection.as_mut() {
      match Pin::new(c).poll(&mut cx()) {
        Poll::Ready(Ok(())) => {
          self.ended = Some("closed".to_string());
          self.connection = None;
        },
        Poll::Ready(Err(e)) => {
          self.ended = Some(render_error(&e));
          self.connection = None;
        },
        Poll::Pending => {},
      }
    }
    let out = std::mem::take(&mut self.io.pipe().output);
    if !out.is_empty() && self.conn.write_all(&out).is_err() {
      self.ended.get_or_insert("<write failed>".to_string());
    }
  }

  /// Reads what the server sent within `wait`; false once the socket is closed.
  fn read(&mut self, wait: Duration) -> bool {
    let _ = self.conn.set_read_timeout(Some(wait));
    let mut chunk = [0u8; 16384];
    match self.conn.read(&mut chunk) {
      Ok(0) => {
        self.io.pipe().eof = true;
        false
      },
      Ok(n) => {
        self.io.pipe().input.extend_from_slice(&chunk[.. n]);
        true
      },
      Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => true,
      Err(_) => {
        self.io.pipe().eof = true;
        false
      },
    }
  }

  /// Waits up to a second for the server's settings to allow extended `CONNECT`.
  fn await_extended_connect(&mut self) {
    self.drive();
    let deadline = Instant::now() + Duration::from_secs(1);
    while self
      .send
      .as_ref()
      .is_some_and(|s| !s.is_extended_connect_protocol_enabled())
      && Instant::now() < deadline
    {
      if !self.read(Duration::from_millis(20)) {
        break;
      }
      self.drive();
    }
  }

  fn start(&mut self, r: &H2Request) -> Exchange {
    if r.protocol.is_some() {
      self.await_extended_connect();
    }
    let Some(send) = self.send.as_mut() else {
      return Exchange::Done("<no connection>".to_string());
    };
    let method = match r.protocol {
      Some(_) => "CONNECT",
      None => r.method.as_str(),
    };
    let mut builder = http::Request::builder()
      .method(method)
      .uri(format!("http://{}{}", r.authority, r.path));
    for (k, v) in &r.headers {
      builder = builder.header(k, v);
    }
    let end = r.body.is_empty() && r.trailers.is_empty() && !r.reset && !r.keep_open;
    let mut request = builder.body(()).unwrap();
    if let Some(p) = &r.protocol {
      request
        .extensions_mut()
        .insert(h2::ext::Protocol::from(p.as_str()));
    }
    let (response, mut stream) = match send.send_request(request, end) {
      Ok(s) => s,
      Err(e) => return Exchange::Done(render_error(&e)),
    };
    if !r.body.is_empty() {
      let _ = stream.send_data(
        Bytes::from(r.body.clone()),
        r.trailers.is_empty() && !r.reset && !r.keep_open,
      );
    }
    if !r.trailers.is_empty() {
      let mut t = http::HeaderMap::new();
      for (k, v) in &r.trailers {
        t.append(
          http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
          http::HeaderValue::from_str(v).unwrap(),
        );
      }
      let _ = stream.send_trailers(t);
    }
    if r.reset {
      stream.send_reset(h2::Reason::CANCEL);
      self.drive();
      return Exchange::Done("<reset by the client>".to_string());
    }
    self.open.push(stream);
    Exchange::Waiting(response)
  }

  /// Sends `requests`, each on its own stream at once, and renders their responses.
  pub fn exchange(&mut self, requests: &[H2Request], timeout: Duration) -> Vec<String> {
    let mut exchanges: Vec<Exchange> = requests.iter().map(|r| self.start(r)).collect();
    self.drive();
    let deadline = Instant::now() + timeout;
    loop {
      for e in exchanges.iter_mut() {
        advance(e, self.hold);
      }
      if exchanges.iter().all(|e| matches!(e, Exchange::Done(_))) {
        break;
      }
      if Instant::now() > deadline {
        break;
      }
      let open = self.read(Duration::from_millis(20));
      self.drive();
      if !open && self.connection.is_none() {
        for e in exchanges.iter_mut() {
          advance(e, self.hold);
        }
        break;
      }
    }
    exchanges
      .into_iter()
      .map(|e| match e {
        Exchange::Done(s) => s,
        Exchange::Waiting(_) => "<no response>".to_string(),
        Exchange::Body { rendered, data, .. } => {
          format!("{rendered}{}<incomplete>", String::from_utf8_lossy(&data))
        },
      })
      .collect()
  }

  /// How the connection is after `wait`: open, closed, or gone away.
  /// Keeps reading for `wait`, answering what the server asks of the connection, such as `PING`s.
  pub fn awake(&mut self, wait: Duration) {
    let deadline = Instant::now() + wait;
    while self.ended.is_none() && Instant::now() < deadline {
      let left = deadline.saturating_duration_since(Instant::now());
      if !self.read(
        left
          .min(Duration::from_millis(20))
          .max(Duration::from_millis(1)),
      ) {
        self.drive();
        break;
      }
      self.drive();
    }
  }

  pub fn end(mut self, wait: Duration) -> String {
    let deadline = Instant::now() + wait;
    while self.ended.is_none() && Instant::now() < deadline {
      if !self.read(Duration::from_millis(20)) {
        self.drive();
        break;
      }
      self.drive();
    }
    self.drive();
    let _ = self.conn.shutdown(std::net::Shutdown::Both);
    self.ended.unwrap_or_else(|| "open".to_string())
  }
}

fn advance(e: &mut Exchange, hold: bool) {
  loop {
    match e {
      Exchange::Waiting(f) => match Pin::new(&mut *f).poll(&mut cx()) {
        Poll::Ready(Ok(r)) => {
          let mut rendered = format!("HTTP/2 {}\r\n", r.status().as_u16());
          for (k, v) in r.headers() {
            if let Some(shown) = shown(k.as_str(), v) {
              rendered.push_str(&format!("{k}: {shown}\r\n"));
            }
          }
          rendered.push_str("\r\n");
          *e = Exchange::Body {
            rendered,
            body: r.into_body(),
            data: Vec::new(),
          };
        },
        Poll::Ready(Err(err)) => *e = Exchange::Done(render_error(&err)),
        Poll::Pending => return,
      },
      Exchange::Body {
        rendered,
        body,
        data,
      } => match body.poll_data(&mut cx()) {
        Poll::Ready(Some(Ok(d))) => {
          if !hold {
            let _ = body.flow_control().release_capacity(d.len());
          }
          data.extend_from_slice(&d);
        },
        Poll::Ready(Some(Err(err))) => {
          *e = Exchange::Done(format!(
            "{rendered}{}{}",
            String::from_utf8_lossy(data),
            render_error(&err)
          ));
        },
        Poll::Ready(None) => match body.poll_trailers(&mut cx()) {
          Poll::Ready(Ok(t)) => {
            // Compressors differ in the bytes they write, but not in what those decode to.
            let encoding = rendered
              .lines()
              .find_map(|line| line.strip_prefix("content-encoding: "));
            let body = match encoding.and_then(|e| crate::coding::decoded(e, data)) {
              Some(decoded) if !data.is_empty() => decoded,
              _ => String::from_utf8_lossy(data).into_owned(),
            };
            let mut done = format!("{rendered}{body}");
            for (k, v) in t.iter().flatten() {
              if let Some(shown) = shown(k.as_str(), v) {
                done.push_str(&format!("\r\ntrailer {k}: {shown}"));
              }
            }
            *e = Exchange::Done(done);
          },
          Poll::Ready(Err(err)) => {
            *e = Exchange::Done(format!(
              "{rendered}{}{}",
              String::from_utf8_lossy(data),
              render_error(&err)
            ));
          },
          Poll::Pending => return,
        },
        Poll::Pending => return,
      },
      Exchange::Done(_) => return,
    }
  }
}

/// The header as it is shown, with what differs from run to run masked, if it is shown.
fn shown(name: &str, v: &http::HeaderValue) -> Option<String> {
  let value = String::from_utf8_lossy(v.as_bytes()).into_owned();
  Some(match name {
    "date" | "x-envoy-upstream-service-time" => "*".to_string(),
    // How long the bandwidth limit filter saw a body take, not how long it held it.
    _ if name.ends_with("bandwidth-request-delay-ms")
      || name.ends_with("bandwidth-response-delay-ms") =>
    {
      "*".to_string()
    },
    "x-request-id" => crate::masked_request_id(&value),
    "set-cookie" => crate::oauth2_cookie(&crate::generated_cookie(&value))?,
    "location" => crate::oauth2_location(&value),
    _ => value,
  })
}

fn render_error(e: &h2::Error) -> String {
  if let Some(r) = e.reason() {
    if e.is_go_away() {
      return format!("<goaway {r:?}>");
    }
    return format!("<reset {r:?}>");
  }
  if e.is_io() {
    return "<closed>".to_string();
  }
  format!("<error {e}>")
}
