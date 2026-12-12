//! Request mirroring, as the router's shadow streams: each mirror goes on its own upstream
//! connection, as `ShadowWriterImpl` sends it through the cluster's async client, and its response
//! is read and dropped.

use super::router_stats::AsyncStats;
use super::{
  Action,
  ConnectOptions,
  Connection,
  OutlierResult,
  Timer,
  UpstreamFailure,
  UpstreamId,
};
use crate::codec::http1::{ClientEvent, Http1Client};
use crate::codec::CodecError;
use crate::headers::HeaderMap;

pub(super) struct Shadow {
  id: UpstreamId,
  client: Http1Client,
  /// The request bytes, until the connection is ready.
  pending: Option<Vec<u8>>,
  /// The whole request went, and the timeout runs.
  request_done: bool,
  /// The route timeout, which the async client's router starts when the request is complete.
  timeout_ms: u64,
  /// The response headers came.
  started: bool,
  /// When the whole request went.
  request_done_ms: Option<u64>,
  stats: AsyncStats,
}

impl Connection {
  /// `streamingShadow` for each of `requests`, which mirror the request the router is forwarding.
  pub(super) fn start_shadows(
    &mut self,
    requests: Vec<(String, HeaderMap)>,
    end_stream: bool,
    timeout_ms: u64,
  ) {
    for (cluster, mut headers) in requests {
      // `AsyncStreamImpl::sendHeaders` marks the request internal and appends the node's address,
      // which a module cannot learn, to `x-forwarded-for`.
      headers.set_in_place(b"x-envoy-internal", b"true");
      if let Some(local) = self.downstream.local {
        headers.append_value(b"x-forwarded-for", local.ip().to_string().as_bytes(), b",");
      }
      if timeout_ms > 0 && !self.shared.settings.router.suppress_envoy_headers {
        headers.set_in_place(
          b"x-envoy-expected-rq-timeout-ms",
          timeout_ms.to_string().as_bytes(),
        );
      }
      let mut client = Http1Client::default();
      let mut bytes = Vec::new();
      super::encode_upstream_headers(
        &mut client,
        &*self.shared.env,
        &headers,
        end_stream,
        None,
        &mut bytes,
      );
      self.next_upstream_id += 1;
      let id = self.next_upstream_id;
      self.actions.push(Action::UpstreamConnect {
        id,
        cluster: cluster.clone(),
        options: ConnectOptions::default(),
      });
      let grpc = crate::router::is_grpc_request(&headers);
      self.shadows.push(Shadow {
        id,
        client,
        pending: Some(bytes),
        request_done: false,
        timeout_ms,
        started: false,
        request_done_ms: None,
        stats: AsyncStats::new(cluster, grpc),
      });
      if end_stream {
        self.shadow_request_done(id);
      }
    }
  }

  /// Sends more of the request to the shadows whose requests are not over.
  pub(super) fn shadow_data(&mut self, data: &[u8], end_stream: bool) {
    self.shadow_write(end_stream, |client, out| {
      client.encode_request_data(data, end_stream, out)
    });
  }

  pub(super) fn shadow_trailers(&mut self, trailers: &HeaderMap) {
    self.shadow_write(true, |client, out| {
      client.encode_request_trailers(trailers, out)
    });
  }

  fn shadow_write(&mut self, end: bool, mut encode: impl FnMut(&mut Http1Client, &mut Vec<u8>)) {
    let mut done = Vec::new();
    for s in self.shadows.iter_mut().filter(|s| !s.request_done) {
      let mut bytes = Vec::new();
      encode(&mut s.client, &mut bytes);
      match s.pending.as_mut() {
        Some(pending) => pending.extend_from_slice(&bytes),
        None if bytes.is_empty() => {},
        None => match self.actions.last_mut() {
          Some(Action::Upstream { id, bytes: b }) if *id == s.id => b.extend_from_slice(&bytes),
          _ => self.actions.push(Action::Upstream { id: s.id, bytes }),
        },
      }
      if end {
        done.push(s.id);
      }
    }
    for id in done {
      self.shadow_request_done(id);
    }
  }

  fn shadow_request_done(&mut self, id: UpstreamId) {
    let now = self.shared.env.now_millis();
    let Some(s) = self.shadows.iter_mut().find(|s| s.id == id) else {
      return;
    };
    s.request_done = true;
    s.request_done_ms = Some(now);
    let ms = s.timeout_ms;
    if ms > 0 {
      self.arm(Timer::Shadow(id), ms);
    }
  }

  /// The router went away: shadows still streaming their requests are cancelled; the others run
  /// to their end.
  pub(super) fn cancel_streaming_shadows(&mut self) {
    let cancelled: Vec<UpstreamId> = self
      .shadows
      .iter()
      .filter(|s| !s.request_done)
      .map(|s| s.id)
      .collect();
    for id in cancelled {
      self.end_shadow(id, Some(false));
    }
  }

  /// The downstream connection is gone, and its shadows with it.
  pub(super) fn close_shadows(&mut self) {
    let ids: Vec<UpstreamId> = self.shadows.iter().map(|s| s.id).collect();
    for id in ids {
      self.end_shadow(id, Some(false));
    }
  }

  pub(super) fn is_shadow(&self, id: UpstreamId) -> bool {
    self.shadows.iter().any(|s| s.id == id)
  }

  pub(super) fn on_shadow_ready(&mut self, id: UpstreamId) {
    if let Some(s) = self.shadows.iter_mut().find(|s| s.id == id) {
      let bytes = s.pending.take().unwrap_or_default();
      self.outlier(id, OutlierResult::ConnectSuccess, 0);
      if !bytes.is_empty() {
        self.actions.push(Action::Upstream { id, bytes });
      }
    }
  }

  pub(super) fn on_shadow_failure(&mut self, id: UpstreamId, failure: UpstreamFailure) {
    if self.is_shadow(id) {
      self.outlier_failure(id, failure);
    }
    if let Some(s) = self.shadows.iter_mut().find(|s| s.id == id) {
      s.stats.failure(&mut self.actions, id, failure);
    }
    self.on_shadow_gone(id, false);
  }

  /// The shadow's connection could not be had, or closed: it is over, with nothing to let go of.
  pub(super) fn on_shadow_gone(&mut self, id: UpstreamId, eof: bool) {
    if eof {
      if let Some(s) = self.shadows.iter_mut().find(|s| s.id == id) {
        s.client.dispatch(&[], true);
      }
      self.read_shadow(id);
    }
    self.end_shadow(id, None);
  }

  pub(super) fn on_shadow_data(&mut self, id: UpstreamId, data: &[u8], end_stream: bool) {
    if let Some(s) = self.shadows.iter_mut().find(|s| s.id == id) {
      s.client.dispatch(data, end_stream);
    }
    self.read_shadow(id);
  }

  pub(super) fn on_shadow_timeout(&mut self, id: UpstreamId) {
    if let Some(s) = self.shadows.iter_mut().find(|s| s.id == id) {
      let host = s.pending.is_none().then_some(id);
      let started = s.started;
      s.stats.timeout(&mut self.actions, host, started);
      if host.is_some() && !started {
        self.outlier(id, OutlierResult::Timeout, 504);
      }
    }
    self.end_shadow(id, Some(false));
  }

  /// Reads the shadow's response until it ends.
  fn read_shadow(&mut self, id: UpstreamId) {
    while let Some(s) = self.shadows.iter_mut().find(|s| s.id == id) {
      let Some(event) = s.client.poll() else {
        return;
      };
      let grpc = s.stats.grpc;
      let started = s.started;
      s.started |= matches!(event, ClientEvent::Headers { .. });
      let stats = &mut s.stats;
      let out = &mut self.actions;
      match &event {
        ClientEvent::Headers {
          headers,
          end_stream,
        } => stats.headers(out, id, headers, *end_stream),
        ClientEvent::Informational(h) => stats.headers(out, id, h, false),
        ClientEvent::Trailers(t) => stats.trailers(out, id, t),
        ClientEvent::Error(e) => {
          let status = if *e == CodecError::PrematureClose {
            503
          } else {
            502
          };
          stats.abort(out, Some(id), status, started);
        },
        ClientEvent::Data { .. } => {},
      }
      match &event {
        ClientEvent::Headers { headers, .. } => self.outlier_response(id, headers, grpc),
        ClientEvent::Error(_) => self.outlier(id, OutlierResult::ConnectFailed, 0),
        _ => {},
      }
      let Some(s) = self.shadows.iter_mut().find(|s| s.id == id) else {
        return;
      };
      let end = match event {
        ClientEvent::Headers { end_stream, .. } | ClientEvent::Data { end_stream, .. } => {
          end_stream
        },
        ClientEvent::Trailers(_) => true,
        ClientEvent::Informational(_) => false,
        ClientEvent::Error(_) => {
          self.end_shadow(id, Some(false));
          return;
        },
      };
      if end {
        let reusable = s.request_done && s.client.reusable();
        if let Some(done) = s.request_done_ms {
          let ms = self.shared.env.now_millis().saturating_sub(done);
          s.stats.complete(&mut self.actions, id, ms);
        }
        self.end_shadow(id, Some(reusable));
        return;
      }
    }
  }

  /// Forgets the shadow; its connection is released if `Some(true)`, closed if `Some(false)`.
  fn end_shadow(&mut self, id: UpstreamId, connection: Option<bool>) {
    let Some(i) = self.shadows.iter().position(|s| s.id == id) else {
      return;
    };
    self.shadows.swap_remove(i);
    self.disarm(Timer::Shadow(id));
    match connection {
      Some(true) => self.actions.push(Action::UpstreamRelease(id)),
      Some(false) => self.actions.push(Action::UpstreamClose(id)),
      None => {},
    }
  }
}
