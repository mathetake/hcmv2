//! The downstream HTTP/2 codec: the `h2` crate's server, driven sans-IO over in-memory buffers.
//! Every call drives the connection until it can't progress, so a no-op waker is enough.

use super::StreamId;
use crate::headers::HeaderMap;
use bytes::Bytes;
use h2::server::{Connection, Handshake, SendResponse};
use h2::{Reason, RecvStream, SendStream};
use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// `http2_protocol_options`, as the downstream codec applies them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Http2Settings {
  pub max_concurrent_streams: u32,
  pub initial_stream_window_size: u32,
  pub initial_connection_window_size: u32,
  pub hpack_table_size: u32,
  pub max_header_list_size: u32,
  pub allow_connect: bool,
}

impl Default for Http2Settings {
  fn default() -> Self {
    Self {
      max_concurrent_streams: 1024,
      initial_stream_window_size: 16 * 1024 * 1024,
      initial_connection_window_size: 24 * 1024 * 1024,
      hpack_table_size: 4096,
      max_header_list_size: 60 * 1024,
      allow_connect: false,
    }
  }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Http2Event {
  Headers {
    stream: StreamId,
    headers: HeaderMap,
    end_stream: bool,
  },
  Data {
    stream: StreamId,
    data: Vec<u8>,
    end_stream: bool,
  },
  Trailers {
    stream: StreamId,
    trailers: HeaderMap,
  },
  /// The peer reset `stream`, or the codec did as the peer broke the protocol on it.
  Reset { stream: StreamId, remote: bool },
  /// The connection failed, and is going away. A `protocol` error is the peer breaking HTTP/2;
  /// otherwise the peer closed the connection or went away with an error.
  Error { protocol: bool },
}

#[derive(Default)]
struct Pipe {
  input: Vec<u8>,
  output: Vec<u8>,
  eof: bool,
}

#[derive(Clone, Default)]
struct MemIo(Arc<Mutex<Pipe>>);

impl MemIo {
  fn pipe(&self) -> std::sync::MutexGuard<'_, Pipe> {
    self.0.lock().unwrap_or_else(|e| e.into_inner())
  }
}

impl AsyncRead for MemIo {
  fn poll_read(
    self: Pin<&mut Self>,
    _: &mut Context<'_>,
    buf: &mut ReadBuf<'_>,
  ) -> Poll<io::Result<()>> {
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
  fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
    self.pipe().output.extend_from_slice(buf);
    Poll::Ready(Ok(buf.len()))
  }

  fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
    Poll::Ready(Ok(()))
  }

  fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
    Poll::Ready(Ok(()))
  }
}

enum State {
  Handshaking(Handshake<MemIo, Bytes>),
  Open(Connection<MemIo, Bytes>),
  Closed,
}

struct Stream {
  recv: Option<RecvStream>,
  respond: SendResponse<Bytes>,
  send: Option<SendStream<Bytes>>,
}

/// Headers HTTP/2 forbids, as they are about the HTTP/1 connection.
const CONNECTION_HEADERS: [&[u8]; 5] = [
  b"connection",
  b"keep-alive",
  b"proxy-connection",
  b"transfer-encoding",
  b"upgrade",
];

pub struct Http2Server {
  io: MemIo,
  state: State,
  streams: BTreeMap<StreamId, Stream>,
  events: VecDeque<Http2Event>,
  /// The largest id of a stream the peer opened.
  last_stream: u32,
  /// Whether new streams are refused, after the last `GOAWAY`.
  refusing: bool,
}

impl Http2Server {
  pub fn new(settings: &Http2Settings) -> Self {
    let io = MemIo::default();
    let mut builder = h2::server::Builder::new();
    builder
      .max_concurrent_streams(settings.max_concurrent_streams)
      .initial_window_size(settings.initial_stream_window_size)
      .initial_connection_window_size(settings.initial_connection_window_size)
      .header_table_size(settings.hpack_table_size)
      .max_header_list_size(settings.max_header_list_size);
    if settings.allow_connect {
      builder.enable_connect_protocol();
    }
    let mut server = Self {
      state: State::Handshaking(builder.handshake(io.clone())),
      io,
      streams: BTreeMap::new(),
      events: VecDeque::new(),
      last_stream: 0,
      refusing: false,
    };
    server.drive();
    server
  }

  /// Feeds downstream bytes. `end_stream` reports that the downstream half-closed.
  pub fn dispatch(&mut self, data: &[u8], end_stream: bool) {
    {
      let mut p = self.io.pipe();
      p.input.extend_from_slice(data);
      p.eof |= end_stream;
    }
    self.drive();
  }

  pub fn poll(&mut self) -> Option<Http2Event> {
    self.events.pop_front()
  }

  /// The bytes to write downstream.
  pub fn take_output(&mut self) -> Vec<u8> {
    std::mem::take(&mut self.io.pipe().output)
  }

  pub fn is_closed(&self) -> bool {
    matches!(self.state, State::Closed)
  }

  /// Whether `stream` is open on the codec, with a response to send.
  pub fn has_stream(&self, stream: StreamId) -> bool {
    self.streams.contains_key(&stream)
  }

  pub fn encode_informational(&mut self, stream: StreamId, headers: &HeaderMap) {
    let Some(s) = self.streams.get_mut(&stream) else {
      return;
    };
    if let Some(response) = response(headers) {
      let _ = s.respond.send_informational(response);
    }
    self.drive();
  }

  pub fn encode_headers(&mut self, stream: StreamId, headers: &HeaderMap, end_stream: bool) {
    let Some(s) = self.streams.get_mut(&stream) else {
      return;
    };
    match response(headers).map(|r| s.respond.send_response(r, end_stream)) {
      Some(Ok(send)) if !end_stream => s.send = Some(send),
      Some(Ok(_)) => self.finish(stream),
      _ => self.reset(stream),
    }
    self.drive();
  }

  pub fn encode_data(&mut self, stream: StreamId, data: &[u8], end_stream: bool) {
    let Some(send) = self.streams.get_mut(&stream).and_then(|s| s.send.as_mut()) else {
      return;
    };
    if send
      .send_data(Bytes::copy_from_slice(data), end_stream)
      .is_err()
    {
      self.reset(stream);
    } else if end_stream {
      self.finish(stream);
    }
    self.drive();
  }

  pub fn encode_trailers(&mut self, stream: StreamId, trailers: &HeaderMap) {
    let Some(send) = self.streams.get_mut(&stream).and_then(|s| s.send.as_mut()) else {
      return;
    };
    if send.send_trailers(header_map(trailers)).is_err() {
      self.reset(stream);
    } else {
      self.finish(stream);
    }
    self.drive();
  }

  /// Resets `stream`, whose response is not complete, with `INTERNAL_ERROR` as Envoy's codec
  /// resets a stream locally.
  pub fn reset(&mut self, stream: StreamId) {
    if let Some(mut s) = self.streams.remove(&stream) {
      match s.send.as_mut() {
        Some(send) => send.send_reset(Reason::INTERNAL_ERROR),
        None => s.respond.send_reset(Reason::INTERNAL_ERROR),
      }
    }
    self.drive();
  }

  /// `shutdownNotice`: a `GOAWAY` with the largest stream id, so that the peer opens no more.
  pub fn shutdown_notice(&mut self) {
    self.go_away(0x7fff_ffff);
  }

  /// `goAway`: a `GOAWAY` with the last stream the peer opened, after which its new streams are
  /// refused.
  pub fn go_away_now(&mut self) {
    self.refusing = true;
    self.go_away(self.last_stream);
  }

  /// Writes a `GOAWAY` frame with no error after what `h2` wrote, which sends one only with a
  /// `PING` or with every stream reset.
  fn go_away(&mut self, last_stream: u32) {
    if !matches!(self.state, State::Open(_)) {
      return;
    }
    self.drive();
    let mut frame = vec![0, 0, 8, 7, 0, 0, 0, 0, 0];
    frame.extend_from_slice(&(last_stream & 0x7fff_ffff).to_be_bytes());
    frame.extend_from_slice(&0u32.to_be_bytes());
    self.io.pipe().output.extend_from_slice(&frame);
  }

  /// The response to `stream` is complete. Once it is written, `h2` resets the stream if its
  /// request is still going, as `doEndStream` does.
  fn finish(&mut self, stream: StreamId) {
    self.streams.remove(&stream);
  }

  fn drive(&mut self) {
    let mut cx = Context::from_waker(Waker::noop());
    loop {
      let mut progress = false;
      if let State::Handshaking(h) = &mut self.state {
        match Pin::new(h).poll(&mut cx) {
          Poll::Ready(Ok(c)) => self.state = State::Open(c),
          Poll::Ready(Err(e)) => self.fail(&e),
          Poll::Pending => return,
        }
      }
      let State::Open(c) = &mut self.state else {
        return;
      };
      match c.poll_accept(&mut cx) {
        Poll::Ready(Some(Ok((request, respond)))) => {
          progress = true;
          self.accept(request, respond);
        },
        Poll::Ready(Some(Err(e))) => {
          self.fail(&e);
          return;
        },
        Poll::Ready(None) => {
          self.close_streams();
          self.state = State::Closed;
          return;
        },
        Poll::Pending => {},
      }
      progress |= self.read_streams(&mut cx);
      if !progress {
        return;
      }
    }
  }

  fn fail(&mut self, e: &h2::Error) {
    self.close_streams();
    self.state = State::Closed;
    self.events.push_back(Http2Event::Error {
      protocol: e.is_library(),
    });
  }

  fn close_streams(&mut self) {
    for (stream, _) in std::mem::take(&mut self.streams) {
      self.events.push_back(Http2Event::Reset {
        stream,
        remote: true,
      });
    }
  }

  fn accept(&mut self, request: http::Request<RecvStream>, mut respond: SendResponse<Bytes>) {
    let id = respond.stream_id().as_u32();
    if self.refusing && id > self.last_stream {
      respond.send_reset(Reason::REFUSED_STREAM);
      return;
    }
    self.last_stream = self.last_stream.max(id);
    let stream = StreamId::from(id);
    let (parts, recv) = request.into_parts();
    // `h2` keeps no order of pseudo-headers, so they are in the order clients send them.
    let mut headers = HeaderMap::new();
    headers.add(b":method", parts.method.as_str().as_bytes());
    if let Some(s) = parts.uri.scheme_str() {
      headers.add(b":scheme", s.as_bytes());
    }
    let authority = parts.uri.authority().map(|a| a.as_str().as_bytes());
    if let Some(a) = authority {
      headers.add(b":authority", a);
    }
    if let Some(p) = parts.extensions.get::<h2::ext::Protocol>() {
      headers.add(b":protocol", p.as_str().as_bytes());
    }
    if let Some(pq) = parts.uri.path_and_query() {
      if parts.method != http::Method::CONNECT || pq.as_str() != "/" {
        headers.add(b":path", pq.as_str().as_bytes());
      }
    }
    let mut cookies: Vec<&[u8]> = Vec::new();
    for (name, value) in &parts.headers {
      let (name, value) = (name.as_str().as_bytes(), value.as_bytes());
      if name == b"cookie" {
        cookies.push(value);
      } else if name == b"host" && authority.is_none() {
        headers.add(b":authority", value);
      } else {
        headers.add(name, value);
      }
    }
    if !cookies.is_empty() {
      headers.add(b"cookie", &cookies.join(&b"; "[..]));
    }
    let end_stream = recv.is_end_stream();
    self.events.push_back(Http2Event::Headers {
      stream,
      headers,
      end_stream,
    });
    self.streams.insert(
      stream,
      Stream {
        recv: (!end_stream).then_some(recv),
        respond,
        send: None,
      },
    );
  }

  /// Reads the bodies, trailers and resets of the open streams.
  fn read_streams(&mut self, cx: &mut Context<'_>) -> bool {
    let mut progress = false;
    let mut gone = Vec::new();
    for (&id, s) in self.streams.iter_mut() {
      let reset = match s.send.as_mut() {
        Some(send) => send.poll_reset(cx),
        None => s.respond.poll_reset(cx),
      };
      if let Poll::Ready(r) = reset {
        progress = true;
        gone.push(id);
        self.events.push_back(Http2Event::Reset {
          stream: id,
          remote: r.is_ok(),
        });
        continue;
      }
      while let Some(recv) = s.recv.as_mut() {
        match recv.poll_data(cx) {
          Poll::Ready(Some(Ok(data))) => {
            progress = true;
            let _ = recv.flow_control().release_capacity(data.len());
            let end_stream = recv.is_end_stream();
            self.events.push_back(Http2Event::Data {
              stream: id,
              data: data.to_vec(),
              end_stream,
            });
            if end_stream {
              s.recv = None;
            }
          },
          Poll::Ready(Some(Err(e))) => {
            progress = true;
            gone.push(id);
            self.events.push_back(Http2Event::Reset {
              stream: id,
              remote: e.is_remote(),
            });
            break;
          },
          Poll::Ready(None) => match recv.poll_trailers(cx) {
            Poll::Ready(Ok(trailers)) => {
              progress = true;
              self.events.push_back(match trailers {
                Some(t) => Http2Event::Trailers {
                  stream: id,
                  trailers: headers_of(&t),
                },
                None => Http2Event::Data {
                  stream: id,
                  data: Vec::new(),
                  end_stream: true,
                },
              });
              s.recv = None;
            },
            Poll::Ready(Err(e)) => {
              progress = true;
              gone.push(id);
              self.events.push_back(Http2Event::Reset {
                stream: id,
                remote: e.is_remote(),
              });
              break;
            },
            Poll::Pending => break,
          },
          Poll::Pending => break,
        }
      }
    }
    for id in gone {
      self.streams.remove(&id);
    }
    progress
  }
}

fn headers_of(h: &http::HeaderMap) -> HeaderMap {
  let mut out = HeaderMap::new();
  for (name, value) in h {
    out.add(name.as_str().as_bytes(), value.as_bytes());
  }
  out
}

fn header_map(h: &HeaderMap) -> http::HeaderMap {
  let mut out = http::HeaderMap::with_capacity(h.len());
  for (k, v) in h.iter() {
    if k.starts_with(b":") || CONNECTION_HEADERS.contains(&k) || (k == b"te" && v != b"trailers") {
      continue;
    }
    if let (Ok(k), Ok(v)) = (
      http::HeaderName::from_bytes(k),
      http::HeaderValue::from_bytes(v),
    ) {
      out.append(k, v);
    }
  }
  out
}

fn response(h: &HeaderMap) -> Option<http::Response<()>> {
  let status = std::str::from_utf8(h.get(b":status")?)
    .ok()?
    .parse::<u16>()
    .ok()?;
  let mut response = http::Response::new(());
  *response.status_mut() = http::StatusCode::from_u16(status).ok()?;
  *response.headers_mut() = header_map(h);
  Some(response)
}

/// An `h2` client that talks through bytes, for tests.
#[cfg(test)]
pub(crate) struct TestClient {
  io: MemIo,
  send: Option<h2::client::SendRequest<Bytes>>,
  conn: Option<h2::client::Connection<MemIo, Bytes>>,
}

#[cfg(test)]
type ClientHandshake = dyn Future<
  Output = Result<
    (
      h2::client::SendRequest<Bytes>,
      h2::client::Connection<MemIo, Bytes>,
    ),
    h2::Error,
  >,
>;

#[cfg(test)]
impl TestClient {
  pub fn new() -> Self {
    Self {
      io: MemIo::default(),
      send: None,
      conn: None,
    }
    .start()
  }

  fn start(mut self) -> Self {
    let mut hs: Pin<Box<ClientHandshake>> = Box::pin(h2::client::handshake(self.io.clone()));
    let mut cx = Context::from_waker(Waker::noop());
    if let Poll::Ready(Ok((send, conn))) = hs.as_mut().poll(&mut cx) {
      self.send = Some(send);
      self.conn = Some(conn);
    } else {
      panic!("the client handshake needs no peer");
    }
    self
  }

  /// Bytes for the server.
  pub fn output(&mut self) -> Vec<u8> {
    self.drive();
    std::mem::take(&mut self.io.pipe().output)
  }

  /// Bytes from the server.
  pub fn input(&mut self, data: &[u8]) {
    self.io.pipe().input.extend_from_slice(data);
    self.drive();
  }

  fn drive(&mut self) {
    let mut cx = Context::from_waker(Waker::noop());
    if let Some(c) = self.conn.as_mut() {
      for _ in 0 .. 4 {
        let _ = Pin::new(&mut *c).poll(&mut cx);
      }
    }
  }

  pub fn request(
    &mut self,
    request: http::Request<()>,
    end_stream: bool,
  ) -> (h2::client::ResponseFuture, SendStream<Bytes>) {
    let r = self
      .send
      .as_mut()
      .unwrap()
      .send_request(request, end_stream)
      .unwrap();
    self.drive();
    r
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn poll<F: Future + Unpin>(f: &mut F) -> Poll<F::Output> {
    Pin::new(f).poll(&mut Context::from_waker(Waker::noop()))
  }

  /// An `h2` client talking to an [`Http2Server`] through memory.
  struct Peer {
    server: Http2Server,
    io: MemIo,
    send: h2::client::SendRequest<Bytes>,
    conn: h2::client::Connection<MemIo, Bytes>,
  }

  impl Peer {
    fn new() -> Self {
      Self::with(&Http2Settings::default())
    }

    fn with(settings: &Http2Settings) -> Self {
      let mut server = Http2Server::new(settings);
      let io = MemIo::default();
      let mut handshake = Box::pin(h2::client::handshake(io.clone()));
      for _ in 0 .. 10 {
        if let Poll::Ready(r) = poll(&mut handshake) {
          let (send, conn) = r.unwrap();
          let mut peer = Self {
            server,
            io,
            send,
            conn,
          };
          peer.shuttle();
          return peer;
        }
        let out = std::mem::take(&mut io.pipe().output);
        server.dispatch(&out, false);
        io.pipe().input.extend(server.take_output());
      }
      panic!("no handshake");
    }

    fn shuttle(&mut self) {
      for _ in 0 .. 10 {
        let _ = poll(&mut self.conn);
        let out = std::mem::take(&mut self.io.pipe().output);
        self.server.dispatch(&out, false);
        let back = self.server.take_output();
        if out.is_empty() && back.is_empty() {
          return;
        }
        self.io.pipe().input.extend(back);
      }
    }

    fn request(
      &mut self,
      request: http::Request<()>,
      end_stream: bool,
    ) -> (h2::client::ResponseFuture, SendStream<Bytes>) {
      let r = self.send.send_request(request, end_stream).unwrap();
      self.shuttle();
      r
    }

    fn events(&mut self) -> Vec<Http2Event> {
      std::iter::from_fn(|| self.server.poll()).collect()
    }
  }

  fn get(uri: &str) -> http::Request<()> {
    http::Request::builder().uri(uri).body(()).unwrap()
  }

  fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut h = HeaderMap::new();
    for (k, v) in pairs {
      h.add(k.as_bytes(), v.as_bytes());
    }
    h
  }

  fn body(peer: &mut Peer, response: &mut h2::client::ResponseFuture) -> (u16, Vec<u8>) {
    let Poll::Ready(Ok(r)) = poll(response) else {
      panic!("no response");
    };
    let status = r.status().as_u16();
    let mut recv = r.into_body();
    let mut data = Vec::new();
    let mut cx = Context::from_waker(Waker::noop());
    while let Poll::Ready(Some(Ok(d))) = recv.poll_data(&mut cx) {
      data.extend_from_slice(&d);
    }
    peer.shuttle();
    (status, data)
  }

  #[test]
  fn requests_become_headers_with_pseudo_headers_and_joined_cookies() {
    let mut p = Peer::new();
    let request = http::Request::builder()
      .uri("https://example.com/x?y=1")
      .header("cookie", "a=1")
      .header("x-b", "2")
      .header("cookie", "b=2")
      .body(())
      .unwrap();
    let _ = p.request(request, true);
    assert_eq!(
      p.events(),
      vec![Http2Event::Headers {
        stream: 1,
        headers: headers(&[
          (":method", "GET"),
          (":scheme", "https"),
          (":authority", "example.com"),
          (":path", "/x?y=1"),
          ("x-b", "2"),
          ("cookie", "a=1; b=2"),
        ]),
        end_stream: true,
      }]
    );
  }

  #[test]
  fn request_bodies_and_trailers_become_events() {
    let mut p = Peer::new();
    let request = http::Request::builder()
      .method("POST")
      .uri("http://h/")
      .body(())
      .unwrap();
    let (_, mut send) = p.request(request, false);
    send.send_data(Bytes::from_static(b"ab"), false).unwrap();
    p.shuttle();
    let mut trailers = http::HeaderMap::new();
    trailers.insert("x-t", "1".parse().unwrap());
    send.send_trailers(trailers).unwrap();
    p.shuttle();
    let events = p.events();
    assert_eq!(events.len(), 3, "{events:?}");
    assert!(matches!(
      &events[0],
      Http2Event::Headers {
        end_stream: false,
        ..
      }
    ));
    assert_eq!(
      events[1],
      Http2Event::Data {
        stream: 1,
        data: b"ab".to_vec(),
        end_stream: false
      }
    );
    assert_eq!(
      events[2],
      Http2Event::Trailers {
        stream: 1,
        trailers: headers(&[("x-t", "1")]),
      }
    );
  }

  #[test]
  fn a_body_ending_with_an_empty_frame_ends_the_request() {
    let mut p = Peer::new();
    let request = http::Request::builder()
      .method("POST")
      .uri("http://h/")
      .body(())
      .unwrap();
    let (_, mut send) = p.request(request, false);
    send.send_data(Bytes::from_static(b"ab"), false).unwrap();
    p.shuttle();
    send.send_data(Bytes::new(), true).unwrap();
    p.shuttle();
    let events = p.events();
    assert_eq!(
      events[2 ..],
      [Http2Event::Data {
        stream: 1,
        data: Vec::new(),
        end_stream: true
      }]
    );
  }

  #[test]
  fn responses_go_out_without_connection_headers() {
    let mut p = Peer::new();
    let (mut response, _) = p.request(get("http://h/"), true);
    p.events();
    p.server.encode_headers(
      1,
      &headers(&[
        (":status", "200"),
        ("connection", "close"),
        ("transfer-encoding", "chunked"),
        ("x-a", "1"),
      ]),
      false,
    );
    p.server.encode_data(1, b"hello", true);
    p.shuttle();
    let Poll::Ready(Ok(r)) = poll(&mut response) else {
      panic!("no response");
    };
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers().len(), 1, "{:?}", r.headers());
    assert_eq!(r.headers()["x-a"], "1");
    let mut recv = r.into_body();
    let mut cx = Context::from_waker(Waker::noop());
    let Poll::Ready(Some(Ok(d))) = recv.poll_data(&mut cx) else {
      panic!("no data");
    };
    assert_eq!(&d[..], b"hello");
    assert!(recv.is_end_stream());
    assert!(!p.server.has_stream(1));
  }

  #[test]
  fn trailers_and_informational_headers_go_out() {
    let mut p = Peer::new();
    let (mut response, _) = p.request(get("http://h/"), true);
    p.events();
    p.server
      .encode_informational(1, &headers(&[(":status", "100")]));
    p.server
      .encode_headers(1, &headers(&[(":status", "200")]), false);
    p.server
      .encode_trailers(1, &headers(&[("grpc-status", "0")]));
    p.shuttle();
    let Poll::Ready(Ok(r)) = poll(&mut response) else {
      panic!("no response");
    };
    assert_eq!(r.status(), 200);
    let mut recv = r.into_body();
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(recv.poll_data(&mut cx), Poll::Ready(None)));
    let Poll::Ready(Ok(Some(t))) = recv.poll_trailers(&mut cx) else {
      panic!("no trailers");
    };
    assert_eq!(t["grpc-status"], "0");
  }

  #[test]
  fn a_response_with_its_headers_only_ends_the_stream() {
    let mut p = Peer::new();
    let (mut response, _) = p.request(get("http://h/"), true);
    p.events();
    p.server
      .encode_headers(1, &headers(&[(":status", "204")]), true);
    p.shuttle();
    assert_eq!(body(&mut p, &mut response), (204, Vec::new()));
    assert!(!p.server.has_stream(1));
  }

  #[test]
  fn responses_without_a_valid_status_reset_the_stream() {
    let mut p = Peer::new();
    let (mut response, _) = p.request(get("http://h/"), true);
    p.events();
    p.server
      .encode_headers(1, &headers(&[(":status", "x")]), false);
    p.shuttle();
    let Poll::Ready(Err(e)) = poll(&mut response) else {
      panic!("not reset");
    };
    assert_eq!(e.reason(), Some(Reason::INTERNAL_ERROR));
  }

  #[test]
  fn the_peer_resetting_a_stream_is_an_event() {
    let mut p = Peer::new();
    let (_, mut send) = p.request(get("http://h/"), false);
    p.events();
    send.send_reset(Reason::CANCEL);
    p.shuttle();
    assert_eq!(
      p.events(),
      vec![Http2Event::Reset {
        stream: 1,
        remote: true
      }]
    );
    assert!(!p.server.has_stream(1));
    p.server
      .encode_headers(1, &headers(&[(":status", "200")]), true);
    assert!(p.events().is_empty());
  }

  #[test]
  fn resetting_a_stream_tells_the_peer() {
    let mut p = Peer::new();
    let (mut response, _) = p.request(get("http://h/"), true);
    p.events();
    p.server
      .encode_headers(1, &headers(&[(":status", "200")]), false);
    p.server.reset(1);
    p.shuttle();
    let Poll::Ready(Ok(r)) = poll(&mut response) else {
      panic!("no response");
    };
    let mut recv = r.into_body();
    let mut cx = Context::from_waker(Waker::noop());
    let Poll::Ready(Some(Err(e))) = recv.poll_data(&mut cx) else {
      panic!("not reset");
    };
    assert_eq!(e.reason(), Some(Reason::INTERNAL_ERROR));
  }

  #[test]
  fn streams_are_multiplexed() {
    let mut p = Peer::new();
    let (mut first, _) = p.request(get("http://h/1"), true);
    let (mut second, _) = p.request(get("http://h/2"), true);
    let ids: Vec<_> = p
      .events()
      .into_iter()
      .map(|e| match e {
        Http2Event::Headers { stream, .. } => stream,
        e => panic!("{e:?}"),
      })
      .collect();
    assert_eq!(ids, [1, 3]);
    p.server
      .encode_headers(3, &headers(&[(":status", "201")]), true);
    p.server
      .encode_headers(1, &headers(&[(":status", "200")]), true);
    p.shuttle();
    assert_eq!(body(&mut p, &mut second).0, 201);
    assert_eq!(body(&mut p, &mut first).0, 200);
  }

  #[test]
  fn large_responses_wait_for_window_updates() {
    let mut p = Peer::new();
    let (mut response, _) = p.request(get("http://h/"), true);
    p.events();
    let data = vec![b'x'; 200_000];
    p.server
      .encode_headers(1, &headers(&[(":status", "200")]), false);
    p.server.encode_data(1, &data, true);
    p.shuttle();
    let Poll::Ready(Ok(r)) = poll(&mut response) else {
      panic!("no response");
    };
    let mut recv = r.into_body();
    let mut got = Vec::new();
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0 .. 100 {
      while let Poll::Ready(Some(Ok(d))) = recv.poll_data(&mut cx) {
        recv.flow_control().release_capacity(d.len()).unwrap();
        got.extend_from_slice(&d);
      }
      if recv.is_end_stream() {
        break;
      }
      p.shuttle();
    }
    assert_eq!(got.len(), data.len());
  }

  #[test]
  fn large_requests_get_window_updates() {
    let mut p = Peer::with(&Http2Settings {
      initial_stream_window_size: 65_535,
      initial_connection_window_size: 65_535,
      ..Http2Settings::default()
    });
    let request = http::Request::builder()
      .method("POST")
      .uri("http://h/")
      .body(())
      .unwrap();
    let (_, mut send) = p.request(request, false);
    send
      .send_data(Bytes::from(vec![b'x'; 200_000]), true)
      .unwrap();
    let mut got = 0;
    for _ in 0 .. 100 {
      p.shuttle();
      for e in p.events() {
        if let Http2Event::Data { data, .. } = e {
          got += data.len();
        }
      }
    }
    assert_eq!(got, 200_000);
  }

  #[test]
  fn garbage_fails_the_connection() {
    let mut s = Http2Server::new(&Http2Settings::default());
    s.dispatch(b"GET / HTTP/1.1\r\nhost: h\r\n\r\n", false);
    assert_eq!(s.poll(), Some(Http2Event::Error { protocol: true }));
    assert!(s.is_closed());
  }

  #[test]
  fn the_peer_going_away_closes_the_connection_with_its_streams() {
    let mut p = Peer::new();
    let _ = p.request(get("http://h/"), false);
    p.events();
    p.server.dispatch(b"", true);
    let events = p.events();
    assert!(
      events.contains(&Http2Event::Reset {
        stream: 1,
        remote: true
      }),
      "{events:?}"
    );
    assert!(p.server.is_closed());
  }

  /// The frames in `bytes`: their types and stream ids, with a `GOAWAY`'s last stream id.
  fn frames(mut bytes: &[u8]) -> Vec<(u8, u32)> {
    let mut out = Vec::new();
    while bytes.len() >= 9 {
      let len = usize::from(bytes[0]) << 16 | usize::from(bytes[1]) << 8 | usize::from(bytes[2]);
      let kind = bytes[3];
      let mut id = u32::from_be_bytes(bytes[5 .. 9].try_into().unwrap());
      if kind == 7 {
        id = u32::from_be_bytes(bytes[9 .. 13].try_into().unwrap());
      }
      out.push((kind, id));
      bytes = &bytes[9 + len ..];
    }
    out
  }

  #[test]
  fn a_shutdown_notice_lets_streams_go_on() {
    let mut p = Peer::new();
    let (mut response, _) = p.request(get("http://h/"), true);
    p.events();
    p.server.shutdown_notice();
    let out = p.server.take_output();
    assert_eq!(frames(&out), [(7, 0x7fff_ffff)]);
    p.io.pipe().input.extend(out);
    p.shuttle();
    p.server
      .encode_headers(1, &headers(&[(":status", "200")]), true);
    p.shuttle();
    assert_eq!(body(&mut p, &mut response).0, 200);
  }

  #[test]
  fn after_going_away_new_streams_are_refused() {
    let mut p = Peer::new();
    let (mut first, _) = p.request(get("http://h/"), true);
    p.events();
    p.server.go_away_now();
    let out = p.server.take_output();
    assert_eq!(frames(&out), [(7, 1)]);
    let (mut late, _) = p.send.send_request(get("http://h/late"), true).unwrap();
    let _ = poll(&mut p.conn);
    let late_bytes = std::mem::take(&mut p.io.pipe().output);
    p.io.pipe().input.extend(out);
    p.server.dispatch(&late_bytes, false);
    assert!(p.events().is_empty());
    let back = p.server.take_output();
    assert_eq!(frames(&back), [(3, 3)]);
    p.io.pipe().input.extend(back);
    p.shuttle();
    assert!(matches!(poll(&mut late), Poll::Ready(Err(_))));
    p.server
      .encode_headers(1, &headers(&[(":status", "200")]), true);
    p.shuttle();
    assert_eq!(body(&mut p, &mut first).0, 200);
  }

  #[test]
  fn going_away_needs_an_open_connection() {
    let mut s = Http2Server::new(&Http2Settings::default());
    s.take_output();
    s.shutdown_notice();
    assert!(s.take_output().is_empty());
  }
}
