//! The backend's HTTP/2 port: an `h2` server driven over a blocking socket.
//!
//! It logs each request as `METHOD PATH HTTP/2`, then `:authority` and `:scheme`, the headers, a
//! blank line, the body and any trailers as `trailer k: v` lines, and answers by path:
//! `/reset` resets the stream at once and `/refuse` refuses it, unless the request is a retry;
//! a `/retry` prefix and the query are ignored;
//! `/reset-after-headers` resets it after the response headers and `/close` closes the connection
//! after them; `/trailers` sends `ok` and trailers, `/echo` the request body, `/103` early hints
//! first, `/big` 200000 bytes, `/stream-id` the ID of its stream, `/204` a 204, `/grpc` the
//! request body as a gRPC response with trailers, `/grpc-fail` the same with `grpc-status: 13`,
//! and `/grpc-trailers-only` a gRPC status; anything
//! else gets 200 with `x-backend: 1` and body `ok`. [`authz::CHECK`] goes to [`authz::check`],
//! [`rls::SHOULD_RATE_LIMIT`] to [`rls::should_rate_limit`], [`extproc::PROCESS`] streams to an
//! [`extproc::Session`], which answers each message as it comes, and
//! [`als::STREAM_ACCESS_LOGS`] streams to an [`als::Stream`], which logs each message, and
//! [`rlqs::STREAM`] streams to an [`rlqs::Session`], which answers usage reports.

use crate::authz::{self, Answer};
use crate::extproc::{self, Action};
use crate::h2client::{cx, MemIo};
use crate::{als, rlqs, rls};
use bytes::Bytes;
use h2::server::{Connection, SendResponse};
use h2::{Reason, RecvStream, SendStream};
use std::future::Future;
use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::sync::Mutex;
use std::task::Poll;
use std::time::Duration;

/// A gRPC stream that the backend answers message by message.
enum Session {
  ExtProc(extproc::Session),
  Rlqs(rlqs::Session),
}

impl Session {
  fn feed(&mut self, data: &[u8]) -> Vec<(String, Vec<Action>)> {
    match self {
      Self::ExtProc(s) => s.feed(data),
      Self::Rlqs(s) => s.feed(data),
    }
  }

  fn lingers(&self) -> bool {
    matches!(self, Self::ExtProc(s) if s.lingers())
  }
}

struct Request {
  recv: Option<RecvStream>,
  respond: Option<SendResponse<Bytes>>,
  raw: Vec<u8>,
  path: String,
  retry: bool,
  body: Vec<u8>,
  stream: u32,
  session: Option<Session>,
  als: Option<als::Stream>,
  send: Option<SendStream<Bytes>>,
  closed: bool,
}

/// Writes what the server has for the client; false once the socket is broken.
fn flush(io: &MemIo, conn: &mut TcpStream) -> bool {
  let out = std::mem::take(&mut io.pipe().output);
  out.is_empty() || conn.write_all(&out).is_ok()
}

/// Reads what the client sent within `wait`; false once the socket is closed.
fn read(io: &MemIo, conn: &mut TcpStream, wait: Duration) -> bool {
  let _ = conn.set_read_timeout(Some(wait));
  let mut chunk = [0u8; 16384];
  match conn.read(&mut chunk) {
    Ok(0) => false,
    Ok(n) => {
      io.pipe().input.extend_from_slice(&chunk[.. n]);
      true
    },
    Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => true,
    Err(_) => false,
  }
}

fn response(status: u16, headers: &[(&str, &str)]) -> http::Response<()> {
  let mut r = http::Response::builder().status(status);
  for (k, v) in headers {
    r = r.header(*k, *v);
  }
  r.body(()).unwrap()
}

fn framed(message: &[u8]) -> Bytes {
  let mut framed = vec![0];
  framed.extend_from_slice(&(message.len() as u32).to_be_bytes());
  framed.extend_from_slice(message);
  Bytes::from(framed)
}

/// Answers on an [`extproc::Session`]'s stream.
fn act(
  r: &mut Request,
  action: Action,
  server: &mut Connection<MemIo, Bytes>,
  io: &MemIo,
  conn: &mut TcpStream,
) {
  if r.closed {
    return;
  }
  let grpc = ("content-type", "application/grpc");
  match action {
    Action::Message(m) => {
      if let Some(mut respond) = r.respond.take() {
        r.send = respond.send_response(response(200, &[grpc]), false).ok();
      }
      if let Some(send) = r.send.as_mut() {
        let _ = send.send_data(framed(&m), false);
      }
    },
    Action::Close(status, message) => {
      let status = status.to_string();
      let mut headers = vec![("grpc-status", status.as_str())];
      if !message.is_empty() {
        headers.push(("grpc-message", message));
      }
      if let Some(mut respond) = r.respond.take() {
        headers.insert(0, grpc);
        let _ = respond.send_response(response(200, &headers), true);
      } else if let Some(send) = r.send.as_mut() {
        let mut t = http::HeaderMap::new();
        for (k, v) in headers {
          t.insert(k, http::HeaderValue::from_str(v).unwrap());
        }
        let _ = send.send_trailers(t);
      }
      r.closed = true;
    },
    Action::Http(status) => {
      if let Some(mut respond) = r.respond.take() {
        let _ = respond.send_response(response(status, &[]), true);
      }
      r.closed = true;
    },
    Action::Reset => {
      if let Some(mut respond) = r.respond.take() {
        respond.send_reset(Reason::INTERNAL_ERROR);
      } else if let Some(send) = r.send.as_mut() {
        send.send_reset(Reason::INTERNAL_ERROR);
      }
      r.closed = true;
    },
    Action::Wait(d) => {
      let _ = server.poll_closed(&mut cx());
      let _ = flush(io, conn);
      std::thread::sleep(d);
    },
  }
}

pub(crate) fn serve(mut conn: TcpStream, log: &Mutex<Vec<Vec<u8>>>) {
  let io = MemIo::default();
  let mut handshake = Box::pin(h2::server::handshake(io.clone()));
  let mut server = loop {
    match handshake.as_mut().poll(&mut cx()) {
      Poll::Ready(Ok(s)) => break s,
      Poll::Ready(Err(_)) => return,
      Poll::Pending => {},
    }
    if !flush(&io, &mut conn) || !read(&io, &mut conn, Duration::from_millis(20)) {
      return;
    }
  };
  let mut requests: Vec<Request> = Vec::new();
  // Kept until the connection ends, so that no stream is reset while its data waits for window.
  let mut sending = Vec::new();
  // The streams to reset once what they sent so far is written.
  let mut resetting: Vec<h2::SendStream<Bytes>> = Vec::new();
  // The streams that get no answer, which stay open until their client resets them.
  let mut unanswered = Vec::new();
  loop {
    for mut send in resetting.drain(..) {
      let _ = server.poll_closed(&mut cx());
      let _ = flush(&io, &mut conn);
      send.send_reset(Reason::INTERNAL_ERROR);
    }
    loop {
      match server.poll_accept(&mut cx()) {
        Poll::Ready(Some(Ok((request, mut respond)))) => {
          let (parts, recv) = request.into_parts();
          let path = parts
            .uri
            .path_and_query()
            .map_or("/".to_string(), |p| p.to_string());
          let mut raw = format!("{} {path} HTTP/2\r\n", parts.method).into_bytes();
          if let Some(a) = parts.uri.authority() {
            raw.extend_from_slice(format!(":authority: {a}\r\n").as_bytes());
          }
          if let Some(s) = parts.uri.scheme_str() {
            raw.extend_from_slice(format!(":scheme: {s}\r\n").as_bytes());
          }
          for (k, v) in &parts.headers {
            raw.extend_from_slice(k.as_str().as_bytes());
            raw.extend_from_slice(b": ");
            raw.extend_from_slice(v.as_bytes());
            raw.extend_from_slice(b"\r\n");
          }
          raw.extend_from_slice(b"\r\n");
          let path = path.split(['?']).next().unwrap_or_default();
          let path = path.strip_prefix("/retry").unwrap_or(path).to_string();
          let retry = parts
            .headers
            .get("x-envoy-attempt-count")
            .is_some_and(|v| v != "1");
          if !retry && (path == "/reset" || path == "/refuse") {
            log.lock().unwrap().push(raw);
            respond.send_reset(
              if path == "/reset" {
                Reason::INTERNAL_ERROR
              } else {
                Reason::REFUSED_STREAM
              },
            );
            continue;
          }
          let stream = u32::from(respond.stream_id());
          let session = match path.as_str() {
            extproc::PROCESS => Some(Session::ExtProc(extproc::Session::default())),
            rlqs::STREAM => Some(Session::Rlqs(rlqs::Session::default())),
            _ => None,
          };
          if session.is_some() {
            log.lock().unwrap().push(std::mem::take(&mut raw));
          }
          let als =
            (path == als::STREAM_ACCESS_LOGS).then(|| als::Stream::new(std::mem::take(&mut raw)));
          requests.push(Request {
            recv: (!recv.is_end_stream()).then_some(recv),
            respond: Some(respond),
            raw,
            path,
            retry,
            body: Vec::new(),
            stream,
            session,
            als,
            send: None,
            closed: false,
          });
        },
        Poll::Ready(Some(Err(_))) | Poll::Ready(None) => {
          let _ = flush(&io, &mut conn);
          return;
        },
        Poll::Pending => break,
      }
    }
    for r in requests.iter_mut() {
      while let Some(recv) = r.recv.as_mut() {
        match recv.poll_data(&mut cx()) {
          Poll::Ready(Some(Ok(d))) => {
            let _ = recv.flow_control().release_capacity(d.len());
            if let Some(als) = r.als.as_mut() {
              log.lock().unwrap().extend(als.feed(&d));
              continue;
            }
            let Some(session) = r.session.as_mut() else {
              r.body.extend_from_slice(&d);
              continue;
            };
            for (description, actions) in session.feed(&d) {
              log.lock().unwrap().push(description.into_bytes());
              for action in actions {
                act(r, action, &mut server, &io, &mut conn);
              }
            }
          },
          Poll::Ready(Some(Err(_))) => {
            log
              .lock()
              .unwrap()
              .extend(r.als.as_mut().and_then(als::Stream::end));
            r.recv = None;
            r.respond = None;
            r.send = None;
          },
          Poll::Ready(None) if r.session.is_some() => {
            r.recv = None;
            if r.session.as_ref().is_some_and(|s| s.lingers()) {
              let wait = Action::Wait(Duration::from_millis(100));
              act(r, wait, &mut server, &io, &mut conn);
              // The stream is gone if the client reset it or closed its connection.
              let open = read(&io, &mut conn, Duration::from_millis(5));
              let _ = server.poll_closed(&mut cx());
              let reset = !open
                || r
                  .send
                  .as_mut()
                  .is_some_and(|s| matches!(s.poll_reset(&mut cx()), Poll::Ready(_)));
              let outcome = if reset { "reset" } else { "lingered" };
              log
                .lock()
                .unwrap()
                .push(format!("ext_proc stream {outcome}").into_bytes());
            }
            act(r, Action::Close(0, ""), &mut server, &io, &mut conn);
            sending.extend(r.send.take());
          },
          Poll::Ready(None) => match recv.poll_trailers(&mut cx()) {
            _ if r.als.is_some() => {
              log
                .lock()
                .unwrap()
                .extend(r.als.as_mut().and_then(als::Stream::end));
              r.recv = None;
            },
            Poll::Ready(Ok(t)) => {
              let mut trailers = Vec::new();
              for (k, v) in t.iter().flatten() {
                trailers.extend_from_slice(format!("\r\ntrailer {k}: ").as_bytes());
                trailers.extend_from_slice(v.as_bytes());
              }
              r.body.extend_from_slice(&trailers);
              r.recv = None;
            },
            Poll::Ready(Err(_)) => {
              r.recv = None;
              r.respond = None;
            },
            Poll::Pending => break,
          },
          Poll::Pending => break,
        }
      }
    }
    let mut close = false;
    for r in requests
      .iter_mut()
      .filter(|r| r.recv.is_none() && r.session.is_none())
    {
      let Some(mut respond) = r.respond.take() else {
        continue;
      };
      let mut raw = std::mem::take(&mut r.raw);
      // An `Export` of the OpenTelemetry access logger: each record is logged on its own, as
      // how they are batched depends on when the logger's flush timer fires.
      if r.path == als::EXPORT_LOGS {
        let lines = als::export(&r.body);
        let mut log = log.lock().unwrap();
        log.push(raw);
        log.extend(lines.into_iter().map(String::into_bytes));
        drop(log);
        let grpc = ("content-type", "application/grpc");
        if let Ok(mut send) = respond.send_response(response(200, &[grpc]), false) {
          let _ = send.send_data(framed(&[]), false);
          let mut t = http::HeaderMap::new();
          t.insert("grpc-status", http::HeaderValue::from_static("0"));
          let _ = send.send_trailers(t);
          sending.push(send);
        }
        continue;
      }
      let grpc_service = match r.path.as_str() {
        authz::CHECK => Some(authz::check as fn(&[u8]) -> (String, Answer)),
        rls::SHOULD_RATE_LIMIT => Some(rls::should_rate_limit as fn(&[u8]) -> (String, Answer)),
        _ => None,
      };
      if let Some(service) = grpc_service {
        let (description, answer) = service(&r.body);
        raw.extend_from_slice(description.as_bytes());
        log.lock().unwrap().push(raw);
        let grpc = ("content-type", "application/grpc");
        if let Answer::Late(after, _) = &answer {
          std::thread::sleep(*after);
        }
        match answer {
          Answer::Message(m) | Answer::Late(_, m) => {
            if let Ok(mut send) = respond.send_response(response(200, &[grpc]), false) {
              let _ = send.send_data(framed(&m), false);
              let mut t = http::HeaderMap::new();
              t.insert("grpc-status", http::HeaderValue::from_static("0"));
              let _ = send.send_trailers(t);
              sending.push(send);
            }
          },
          Answer::Status(s) => {
            let s = s.to_string();
            let _ = respond.send_response(response(200, &[grpc, ("grpc-status", &s)]), true);
          },
          Answer::Http(s) => {
            let _ = respond.send_response(response(s, &[]), true);
          },
          Answer::Reset => respond.send_reset(Reason::INTERNAL_ERROR),
          Answer::Never => unanswered.push(respond),
          Answer::LateReset => {
            // The reset waits for the headers to be on the wire.
            resetting.extend(respond.send_response(response(200, &[grpc]), false));
          },
        }
        continue;
      }
      if r.path.starts_with(crate::transcoder::PREFIX) {
        let a = crate::transcoder::answer(&raw, &r.body);
        raw.extend_from_slice(&r.body);
        log.lock().unwrap().push(raw);
        let headers: Vec<(&str, &str)> = a.headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let end = a.data.is_empty() && a.trailers.is_none();
        if let Ok(mut send) = respond.send_response(response(a.status, &headers), end) {
          let last = a.data.len();
          for (i, d) in a.data.into_iter().enumerate() {
            let _ = send.send_data(Bytes::from(d), i + 1 == last && a.trailers.is_none());
          }
          if let Some(trailers) = a.trailers {
            let mut t = http::HeaderMap::new();
            for (k, v) in trailers {
              t.insert(k, http::HeaderValue::from_str(&v).unwrap());
            }
            let _ = send.send_trailers(t);
          }
          sending.push(send);
        }
        continue;
      }
      raw.extend_from_slice(&r.body);
      log.lock().unwrap().push(raw);
      let path = if r.retry { "/" } else { r.path.as_str() };
      match path {
        "/204" => {
          let _ = respond.send_response(response(204, &[]), true);
        },
        "/grpc" | "/grpc-fail" => {
          let grpc = ("content-type", "application/grpc");
          if let Ok(mut send) = respond.send_response(response(200, &[grpc]), false) {
            let _ = send.send_data(Bytes::from(std::mem::take(&mut r.body)), false);
            let (status, message) = match path {
              "/grpc" => ("0", "ok"),
              _ => ("13", "boom"),
            };
            let mut t = http::HeaderMap::new();
            t.insert("grpc-status", http::HeaderValue::from_static(status));
            t.insert("grpc-message", http::HeaderValue::from_static(message));
            let _ = send.send_trailers(t);
            sending.push(send);
          }
        },
        "/grpc-trailers-only" => {
          let headers = [("content-type", "application/grpc"), ("grpc-status", "5")];
          let _ = respond.send_response(response(200, &headers), true);
        },
        "/repeated" => {
          let headers = [
            ("cookie", "a"),
            ("cache-control", "x"),
            ("x", "1"),
            ("cookie", "b"),
            ("cache-control", "y"),
            ("content-length", "2"),
          ];
          if let Ok(mut send) = respond.send_response(response(200, &headers), false) {
            let _ = send.send_data(Bytes::from_static(b"ok"), true);
            sending.push(send);
          }
        },
        "/204-with-a-length" => {
          let _ = respond.send_response(response(204, &[("content-length", "0")]), true);
        },
        // `/headers/<n>`: `n` headers, its length among them; `/header-bytes/<n>`: a header of
        // `n` bytes and its length; `/trailers/<n>`: `n` trailers.
        p if p.starts_with("/headers/")
          || p.starts_with("/header-bytes/")
          || p.starts_with("/trailers/") =>
        {
          let (kind, n) = p[1 ..].split_once('/').unwrap();
          let n: usize = n.parse().unwrap_or(0);
          let names: Vec<String> = (0 .. n).map(|i| format!("x{i:03}")).collect();
          let long = "a".repeat(n);
          let mut headers: Vec<(&str, &str)> = match kind {
            "headers" => names[.. n.saturating_sub(1)]
              .iter()
              .map(|k| (k.as_str(), ""))
              .collect(),
            "header-bytes" => vec![("x", long.as_str())],
            _ => Vec::new(),
          };
          if kind != "trailers" {
            headers.push(("content-length", "2"));
          }
          if let Ok(mut send) = respond.send_response(response(200, &headers), false) {
            let _ = send.send_data(Bytes::from_static(b"ok"), kind != "trailers");
            if kind == "trailers" {
              let mut t = http::HeaderMap::new();
              for k in &names {
                t.append(
                  http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                  http::HeaderValue::from_static(""),
                );
              }
              let _ = send.send_trailers(t);
            }
            sending.push(send);
          }
        },
        "/reset-after-headers" | "/close" => {
          let _ = respond.send_response(response(200, &[("content-length", "10")]), false);
          if path == "/close" {
            close = true;
          } else {
            let _ = server.poll_accept(&mut cx());
            let _ = flush(&io, &mut conn);
            std::thread::sleep(Duration::from_millis(50));
            respond.send_reset(Reason::INTERNAL_ERROR);
          }
        },
        _ => {
          if path == "/103" {
            let _ = respond.send_informational(response(103, &[("link", "</style.css>")]));
          }
          let (body, trailers) = match path {
            "/echo" => (std::mem::take(&mut r.body), false),
            "/big" => (vec![b'a'; 200_000], false),
            "/trailers" => (b"ok".to_vec(), true),
            "/stream-id" => (r.stream.to_string().into_bytes(), false),
            _ => (b"ok".to_vec(), false),
          };
          let length = body.len().to_string();
          let headers: &[(&str, &str)] = if path == "/trailers" {
            &[("x-backend", "1")]
          } else {
            &[("x-backend", "1"), ("content-length", &length)]
          };
          if let Ok(mut send) = respond.send_response(response(200, headers), false) {
            let _ = send.send_data(Bytes::from(body), !trailers);
            if trailers {
              let mut t = http::HeaderMap::new();
              t.insert("x-t", http::HeaderValue::from_static("1"));
              let _ = send.send_trailers(t);
            }
            sending.push(send);
          }
        },
      }
    }
    requests.retain(|r| r.respond.is_some() || r.recv.is_some());
    for r in requests.iter_mut().filter(|r| r.closed) {
      sending.extend(r.send.take());
    }
    let _ = server.poll_accept(&mut cx());
    if !flush(&io, &mut conn) || close {
      let _ = conn.shutdown(std::net::Shutdown::Both);
      return;
    }
    if !read(&io, &mut conn, Duration::from_millis(20)) {
      return;
    }
  }
}
