//! The minimal backend's HTTP/2 port, for load tests: gRPC calls are answered without being
//! recorded. `/grpc/<n>` reads the whole request, then sends `n` messages of 64 bytes, each in its
//! own `DATA` frame, and `grpc-status: 0` in trailers.

use bytes::Bytes;
use h2::server::SendResponse;
use std::net::TcpListener;

/// Serves HTTP/2 connections (prior knowledge) accepted from `listener` on `threads` threads of
/// its own.
pub fn serve(listener: TcpListener, threads: usize) {
  std::thread::spawn(move || {
    let rt = tokio::runtime::Builder::new_multi_thread()
      .worker_threads(threads)
      .enable_all()
      .build()
      .unwrap();
    rt.block_on(async move {
      listener.set_nonblocking(true).unwrap();
      let listener = tokio::net::TcpListener::from_std(listener).unwrap();
      loop {
        let Ok((tcp, _)) = listener.accept().await else {
          continue;
        };
        let _ = tcp.set_nodelay(true);
        tokio::spawn(async move {
          let Ok(mut conn) = h2::server::Builder::new()
            .initial_window_size(8 << 20)
            .initial_connection_window_size(32 << 20)
            .handshake::<_, Bytes>(tcp)
            .await
          else {
            return;
          };
          while let Some(Ok((request, respond))) = conn.accept().await {
            tokio::spawn(answer(request, respond));
          }
        });
      }
    });
  });
}

async fn answer(request: http::Request<h2::RecvStream>, mut respond: SendResponse<Bytes>) {
  let messages: usize = request
    .uri()
    .path()
    .strip_prefix("/grpc/")
    .and_then(|n| n.parse().ok())
    .unwrap_or(1);
  let mut body = request.into_body();
  while let Some(chunk) = body.data().await {
    let Ok(chunk) = chunk else {
      return;
    };
    let _ = body.flow_control().release_capacity(chunk.len());
  }
  let response = http::Response::builder()
    .status(200)
    .header("content-type", "application/grpc")
    .body(())
    .unwrap();
  let Ok(mut send) = respond.send_response(response, false) else {
    return;
  };
  let mut message = vec![0u8, 0, 0, 0, 64];
  message.resize(5 + 64, b'r');
  let message = Bytes::from(message);
  for _ in 0 .. messages {
    if send.send_data(message.clone(), false).is_err() {
      return;
    }
  }
  let mut trailers = http::HeaderMap::new();
  trailers.insert("grpc-status", "0".parse().unwrap());
  let _ = send.send_trailers(trailers);
}
