//! Request mirroring, as the router's shadow streams: each mirror goes on its own upstream
//! connection, as `ShadowWriterImpl` sends it through the cluster's async client, and its response
//! is read and dropped.

use super::router_stats::AsyncStats;
use super::{
  Action,
  ClusterStat,
  ConnectOptions,
  Connection,
  OutlierResult,
  Timer,
  UpstreamFailure,
  UpstreamId,
};
use crate::body::Body;
use crate::codec::http1::ClientEvent;
use crate::codec::upstream::UpstreamCodec;
use crate::downstream::HttpProtocol;
use crate::format::{Context, StreamInfo, Timing, UpstreamHost};
use crate::headers::HeaderMap;
use crate::request_headers::append_node_xff;
use crate::response_flags::ResponseFlag;
use crate::stream::TryLog;
use crate::tracing::AsyncSpan;
use envoy_types::pb::envoy::data::accesslog::v3::AccessLogType;
use smallvec::SmallVec;
use std::net::SocketAddr;

pub(super) struct Shadow {
  id: UpstreamId,
  client: UpstreamCodec,
  /// The request bytes, until the connection is ready.
  pending: Option<Vec<u8>>,
  /// Why the codec refuses the request's headers, which a filter made: once the connection is
  /// ready, the mirror ends without them.
  refused: Option<String>,
  /// The whole request went, and the timeout runs.
  request_done: bool,
  /// The route timeout, which the async client's router starts when the request is complete.
  timeout_ms: u64,
  /// The response headers came.
  started: bool,
  /// When the whole request went.
  request_done_ms: Option<u64>,
  stats: AsyncStats,
  log: Option<Box<ShadowLog>>,
  /// The backups of the upstream connection, `downstream_data_disabled_` of the async client's
  /// router: while the request streams, each stops reads from the downstream.
  backed_up: u32,
  /// The request body the router's upstream request holds until the connection is ready, and its
  /// high watermark, the stream's buffer limit as the router gives it to the async client.
  held: u64,
  held_limit: u64,
  /// The connection pool has the shadow wait for its connection.
  held_pending: bool,
  /// The held body is over its limit, a backup.
  held_above: bool,
  /// `child_span_` of the async client's request.
  span: Option<Box<AsyncSpan>>,
}

/// A shadow to start: the request of a mirror policy for its cluster.
pub(super) struct ShadowRequest {
  pub cluster: String,
  pub headers: HeaderMap,
  /// The policy's `trace_sampled`.
  pub trace_sampled: Option<bool>,
}

/// What the router's upstream request of a shadow stream logs. The async client's stream has no
/// downstream connection, and its route no name.
struct ShadowLog {
  headers: HeaderMap,
  record: TryLog,
  host: Option<std::sync::Arc<UpstreamHost>>,
  local: Option<SocketAddr>,
  ready: bool,
  timing: Timing,
  transport_failure_reason: Option<String>,
  /// The stream's `upgrade_chain`, whose router's upstream logs the shadow writes.
  chain: Option<usize>,
}

impl Shadow {
  /// The held body went over its limit once the pool has the shadow wait.
  fn backs_up_held(&mut self) -> bool {
    let above = self.held_pending && !self.held_above && self.held > self.held_limit;
    self.held_above |= above;
    above
  }
}

impl Connection {
  /// `streamingShadow` for each of `requests`, which mirror the request the router is forwarding.
  pub(super) fn start_shadows(
    &mut self,
    requests: Vec<ShadowRequest>,
    end_stream: bool,
    timeout_ms: u64,
  ) {
    for ShadowRequest {
      cluster,
      mut headers,
      trace_sampled,
    } in requests
    {
      // The async client's request has a span under the stream's, sampled as the policy says,
      // and starts by putting the span's context into its headers.
      let span = self
        .stream
        .as_ref()
        .and_then(|s| s.chain.state().tracing.as_ref()?.span.as_ref())
        .and_then(|active| AsyncSpan::start(active, "mirror", trace_sampled, &mut headers))
        .map(Box::new);
      // `AsyncStreamImpl::sendHeaders` marks the request internal and appends the node's address
      // to `x-forwarded-for`.
      headers.set_in_place(b"x-envoy-internal", b"true");
      let header_settings = &self.shared.settings.headers;
      append_node_xff(&mut headers, header_settings, self.downstream.local);
      if timeout_ms > 0 && !self.shared.settings.router.suppress_envoy_headers {
        headers.set_in_place(
          b"x-envoy-expected-rq-timeout-ms",
          timeout_ms.to_string().as_bytes(),
        );
      }
      // The async client's stream is HTTP/1.1 unless the request is gRPC, which the cluster's
      // protocol options then pick from.
      let protocol = if crate::router::is_grpc_request(&headers) {
        HttpProtocol::Http2
      } else {
        HttpProtocol::Http11
      };
      let mut client = super::upstream_codec(&cluster, protocol, &headers, false);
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
        cluster: cluster.as_str().into(),
        options: super::boxed_connect_options(ConnectOptions {
          alpn: Some(client.alpn()),
          ..ConnectOptions::default()
        }),
      });
      let grpc = crate::router::is_grpc_request(&headers);
      let refused = super::request_headers_refusal(&headers);
      let chain = self.stream.as_ref().and_then(|s| s.upgrade_chain);
      let logged = !super::upstream_logs(&self.shared, chain).is_empty();
      let log = logged.then(|| {
        let now = self.shared.env.monotonic_nanos();
        Box::new(ShadowLog {
          headers: headers.clone(),
          record: TryLog {
            logged: true,
            start_ms: self.shared.env.now_millis(),
            start_ns: now,
            ..TryLog::default()
          },
          host: None,
          local: None,
          ready: false,
          timing: Timing {
            upstream_connect_start: Some(now),
            ..Timing::default()
          },
          transport_failure_reason: None,
          chain,
        })
      });
      let flush_ms = self.shared.settings.router.upstream_log_flush_interval_ms;
      if logged && flush_ms > 0 {
        self.arm(Timer::UpstreamLog(id), flush_ms);
      }
      let held_limit = self.stream.as_ref().map_or(u64::MAX, |s| s.buffer_limit);
      self.shadows.push(Shadow {
        id,
        client,
        pending: Some(bytes),
        refused,
        request_done: false,
        timeout_ms,
        started: false,
        request_done_ms: None,
        stats: AsyncStats::new(cluster, grpc, true),
        log,
        backed_up: 0,
        held: 0,
        held_limit,
        held_pending: false,
        held_above: false,
        span,
      });
      if end_stream {
        self.shadow_request_done(id);
      }
    }
  }

  /// Sends more of the request to the shadows whose requests are not over.
  pub(super) fn shadow_data(&mut self, data: &[u8], end_stream: bool) {
    for s in self.shadows.iter_mut().filter(|s| !s.request_done) {
      if let Some(l) = s.log.as_mut() {
        l.record.bytes_sent += data.len() as u64;
      }
    }
    self.shadow_write(end_stream, data.len() as u64, |client, out| {
      client.encode_request_data(data, end_stream, out)
    });
  }

  pub(super) fn shadow_trailers(&mut self, trailers: &HeaderMap) {
    self.shadow_write(true, 0, |client, out| {
      client.encode_request_trailers(trailers, out)
    });
  }

  fn shadow_write(
    &mut self,
    end: bool,
    body_len: u64,
    mut encode: impl FnMut(&mut UpstreamCodec, &mut Vec<u8>),
  ) {
    let mut done = Vec::new();
    let mut watermarks = SmallVec::<[(UpstreamId, bool); 2]>::new();
    for s in self.shadows.iter_mut().filter(|s| !s.request_done) {
      let mut bytes = Vec::new();
      encode(&mut s.client, &mut bytes);
      watermarks.extend(
        s.client
          .take_send_watermarks()
          .into_iter()
          .map(|w| (s.id, w)),
      );
      if s.pending.is_some() {
        s.held += body_len;
        if s.backs_up_held() {
          watermarks.push((s.id, true));
        }
      }
      match s.pending.as_mut() {
        Some(pending) => pending.extend_from_slice(&bytes),
        None if bytes.is_empty() => {},
        None => match self.actions.last_mut() {
          Some(Action::Upstream {
            id,
            bytes: Body::Owned(b),
          }) if *id == s.id => b.extend_from_slice(&bytes),
          _ => self.actions.push(Action::Upstream {
            id: s.id,
            bytes: bytes.into(),
          }),
        },
      }
      if end {
        done.push(s.id);
      }
    }
    // The router takes its watermark callbacks off the streams before it sends their last frame.
    for id in done {
      self.shadow_request_done(id);
    }
    for (id, above) in watermarks {
      self.on_shadow_watermark(id, above);
    }
  }

  fn shadow_request_done(&mut self, id: UpstreamId) {
    let now = self.shared.env.now_millis();
    let Some(s) = self.shadows.iter_mut().find(|s| s.id == id) else {
      return;
    };
    s.request_done = true;
    s.request_done_ms = Some(now);
    if let Some(l) = s.log.as_mut().filter(|l| l.ready) {
      l.timing.last_upstream_tx = Some(self.shared.env.monotonic_nanos());
    }
    let (ms, backed_up) = (s.timeout_ms, s.backed_up);
    if ms > 0 {
      self.arm(Timer::Shadow(id), ms);
    }
    // The router takes its watermark callbacks off the stream as its request ends.
    for _ in 0 .. backed_up {
      self.downstream_read_disable(false);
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
      self.cancel_shadow(id);
    }
  }

  /// The downstream connection is gone, and its shadows with it.
  pub(super) fn close_shadows(&mut self) {
    let ids: Vec<UpstreamId> = self.shadows.iter().map(|s| s.id).collect();
    for id in ids {
      self.cancel_shadow(id);
    }
  }

  /// `AsyncRequestSharedImpl::cancel`.
  fn cancel_shadow(&mut self, id: UpstreamId) {
    let span = self.shadows.iter().find(|s| s.id == id);
    if let Some(sp) = span.and_then(|s| s.span.as_ref()) {
      sp.tag("canceled", "true");
    }
    self.end_shadow(id, Some(false));
  }

  pub(super) fn is_shadow(&self, id: UpstreamId) -> bool {
    self.shadows.iter().any(|s| s.id == id)
  }

  /// The shadow's upstream connection went over its write buffer's high watermark, or back under
  /// its low one: the async client's router counts the backup, and while the request streams, the
  /// stream's sidestream watermark callbacks stop or let go on reads from the downstream.
  pub(super) fn on_shadow_watermark(&mut self, id: UpstreamId, above: bool) {
    let Some(s) = self.shadows.iter_mut().find(|s| s.id == id) else {
      return;
    };
    if above {
      s.backed_up += 1;
    } else if s.backed_up > 0 {
      s.backed_up -= 1;
    } else {
      return;
    }
    let (cluster, streaming) = (s.stats.cluster_name(), !s.request_done);
    self.flow_stat(
      cluster,
      if above {
        ClusterStat::FlowControlBackedUp
      } else {
        ClusterStat::FlowControlDrained
      },
    );
    if streaming {
      self.downstream_read_disable(above);
    }
  }

  /// The shadow `id` takes the HTTP version its connection negotiates.
  pub(super) fn shadow_auto(&self, id: UpstreamId) -> bool {
    self
      .shadows
      .iter()
      .any(|s| s.id == id && s.client.is_auto())
  }

  /// The shadow `id` goes over the HTTP version its connection negotiated.
  pub(super) fn settle_shadow(&mut self, id: UpstreamId, http2: bool) {
    if let Some(s) = self.shadows.iter_mut().find(|s| s.id == id) {
      s.client
        .settle(http2, s.pending.get_or_insert_with(Vec::new));
    }
  }

  /// The shadow `id` goes over HTTP/2.
  pub(super) fn shadow_http2(&self, id: UpstreamId) -> bool {
    self
      .shadows
      .iter()
      .any(|s| s.id == id && s.client.is_http2())
  }

  /// The load balancer picked `host` for the shadow's connection, if `id` is a shadow's.
  pub(super) fn on_shadow_host(
    &mut self,
    id: UpstreamId,
    host: &std::sync::Arc<UpstreamHost>,
  ) -> bool {
    let Some(s) = self.shadows.iter_mut().find(|s| s.id == id) else {
      return false;
    };
    if let Some(l) = s.log.as_mut() {
      l.record.host = true;
      l.host = Some(host.clone());
    }
    if let Some(sp) = s.span.as_mut() {
      sp.host = Some(host.clone());
    }
    true
  }

  pub(super) fn on_shadow_local_address(&mut self, id: UpstreamId, address: SocketAddr) -> bool {
    let Some(s) = self.shadows.iter_mut().find(|s| s.id == id) else {
      return false;
    };
    if let Some(l) = s.log.as_mut() {
      l.local = Some(address);
    }
    true
  }

  /// The connection pool has the shadow `id` wait for its connection: the body sent to it so far
  /// is held.
  pub(super) fn on_shadow_pending(&mut self, id: UpstreamId) {
    let Some(s) = self.shadows.iter_mut().find(|s| s.id == id) else {
      return;
    };
    s.held_pending = true;
    if s.backs_up_held() {
      self.on_shadow_watermark(id, true);
    }
  }

  pub(super) fn on_shadow_ready(&mut self, id: UpstreamId) {
    let now = self.shared.env.monotonic_nanos();
    let resumed = self.resumed.take().filter(|(r, _)| *r == id);
    if let Some(s) = self.shadows.iter_mut().find(|s| s.id == id) {
      // The connection takes the held body.
      let drained = std::mem::take(&mut s.held_above);
      let bytes = s.pending.take().unwrap_or_default();
      let started = match resumed {
        Some((_, session)) => s.client.resume(session),
        None => s.client.start(),
      };
      if let Some(message) = s.refused.take() {
        // `UpstreamCodecFilter::decodeHeaders`: the codec's error is the router's reply to the
        // async client, which the upstream request logs as its response.
        let details = super::refused_details(&message);
        let reply = super::router_reply_with(503, message.into_bytes(), Vec::new(), &details);
        let (headers, _) = crate::filter_chain::local_reply_headers(
          &reply,
          None,
          &mut (),
          |_, _| {},
          |_, _| {},
          |_, _, _, _| b"text/plain".to_vec(),
        );
        if let Some(l) = s.log.as_mut() {
          l.ready = true;
          l.timing.upstream_connect_complete = Some(now);
          l.timing.connection_pool_callback_latency = l
            .timing
            .upstream_connect_start
            .map(|asked| now.saturating_sub(asked));
          l.record.response_code = Some(503);
          l.record.flags.set(ResponseFlag::DownstreamProtocolError);
          l.record.details = Some(details.into());
          l.record.response_headers = Some(headers);
        }
        self.outlier(id, OutlierResult::ConnectSuccess, 0);
        self.end_shadow(id, Some(false));
        return;
      }
      if let Some(l) = s.log.as_mut() {
        l.ready = true;
        l.timing.upstream_connect_complete = Some(now);
        l.timing.connection_pool_callback_latency = l
          .timing
          .upstream_connect_start
          .map(|asked| now.saturating_sub(asked));
        l.timing.first_upstream_tx = Some(now);
        if s.request_done {
          l.timing.last_upstream_tx = Some(now);
        }
      }
      self.outlier(id, OutlierResult::ConnectSuccess, 0);
      for bytes in [Body::Owned(bytes), started] {
        if !bytes.is_empty() {
          self.actions.push(Action::Upstream { id, bytes });
        }
      }
      if self.shared.settings.router.upstream_log_on_stream {
        self.log_shadow(id, AccessLogType::UpstreamPoolReady);
      }
      if drained {
        self.on_shadow_watermark(id, false);
      }
    }
  }

  pub(super) fn on_shadow_failure(
    &mut self,
    id: UpstreamId,
    failure: UpstreamFailure,
    transport_failure_reason: &str,
  ) {
    if self.is_shadow(id) {
      self.outlier_failure(id, failure);
    }
    let now = self.shared.env.monotonic_nanos();
    if let Some(s) = self.shadows.iter_mut().find(|s| s.id == id) {
      s.stats.failure(&mut self.actions, id, failure);
      let has_host = !matches!(
        failure,
        UpstreamFailure::ClusterNotFound | UpstreamFailure::NoHealthyUpstream
      );
      // The router of the async client's stream answers for the failure, and the request ends
      // with that. Without the cluster there is no request, and so no span.
      match failure {
        UpstreamFailure::ClusterNotFound => {
          if let Some(sp) = s.span.take() {
            sp.abandon();
          }
        },
        _ => {
          if let Some(sp) = s.span.as_mut() {
            sp.response_code = Some(503);
            sp.flags.set(match failure {
              UpstreamFailure::NoHealthyUpstream => ResponseFlag::NoHealthyUpstream,
              UpstreamFailure::Overflow => ResponseFlag::UpstreamOverflow,
              _ => ResponseFlag::UpstreamConnectionFailure,
            });
          }
        },
      }
      if let Some(l) = s.log.as_mut().filter(|_| has_host) {
        l.record.host = true;
        if failure == UpstreamFailure::Overflow {
          l.record.flags.set(ResponseFlag::UpstreamOverflow);
        } else {
          l.record.flags.set(ResponseFlag::UpstreamConnectionFailure);
        }
        l.transport_failure_reason = Some(transport_failure_reason.to_string());
        l.timing.connection_pool_callback_latency = l
          .timing
          .upstream_connect_start
          .map(|asked| now.saturating_sub(asked));
      }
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
      let bytes = s.client.take_output();
      let watermarks = s.client.take_send_watermarks();
      if !bytes.is_empty() {
        self.actions.push(Action::Upstream { id, bytes });
      }
      for above in watermarks {
        self.on_shadow_watermark(id, above);
      }
    }
    self.read_shadow(id);
  }

  /// `upstream_log_flush_timer_` of the shadow `id` fired.
  pub(super) fn on_shadow_log_flush(&mut self, id: UpstreamId) {
    if self.is_shadow(id) {
      self.log_shadow(id, AccessLogType::UpstreamPeriodic);
      let ms = self.shared.settings.router.upstream_log_flush_interval_ms;
      self.arm(Timer::UpstreamLog(id), ms);
    }
  }

  /// `UpstreamRequest::upstreamLog` of the shadow `id`, once the load balancer picked its host.
  fn log_shadow(&self, id: UpstreamId, log_type: AccessLogType) {
    let Some(s) = self.shadows.iter().find(|s| s.id == id) else {
      return;
    };
    let Some(l) = s.log.as_deref() else {
      return;
    };
    if !l.record.host {
      return;
    }
    let env = &self.shared.env;
    let now_ns = env.monotonic_nanos();
    let r = &l.record;
    let info = StreamInfo {
      start_ms: r.start_ms,
      now_ms: env.now_millis(),
      no_protocol: !l.ready,
      cluster: Some(s.stats.cluster()),
      response_code: r.response_code,
      response_code_details: r.details.as_deref(),
      response_flags: Some(&r.flags),
      bytes_received: r.bytes_received,
      bytes_sent: if l.ready { r.bytes_sent } else { 0 },
      timing: Timing {
        start: r.start_ns,
        end: (log_type == AccessLogType::UpstreamEnd).then_some(now_ns),
        ..l.timing
      },
      now_ns,
      upstream_transport_failure_reason: l.transport_failure_reason.as_deref(),
      log_type,
      upstream_host: l.host.as_deref(),
      upstream_ready: l.ready,
      upstream_local: l.local,
      upstream_info: true,
      http2: s.client.is_http2(),
      upstream_http2: s.client.is_http2(),
      ..StreamInfo::default()
    };
    let ctx = Context {
      request_headers: Some(&l.headers),
      request_trailers: None,
      response_headers: r.response_headers.as_ref(),
      response_trailers: r.response_trailers.as_ref(),
      local_reply_body: &[],
      info: &info,
    };
    for log in super::upstream_logs(&self.shared, l.chain) {
      log.log(&ctx, &mut || env.random());
    }
  }

  pub(super) fn on_shadow_timeout(&mut self, id: UpstreamId) {
    if let Some(s) = self.shadows.iter_mut().find(|s| s.id == id) {
      let host = s.pending.is_none().then_some(id);
      let started = s.started;
      s.stats.timeout(&mut self.actions, host, started);
      if let Some(sp) = s.span.as_mut() {
        sp.flags.set(ResponseFlag::UpstreamRequestTimeout);
        sp.answer_or_reset(started, 504);
      }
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
      if let Some(sp) = s.span.as_mut() {
        match &event {
          ClientEvent::Headers { headers, .. } => sp.response_code = super::status_code(headers),
          ClientEvent::Error(e) => {
            let flag = super::reset_flag(*e, started, false, false);
            sp.flags.set(flag);
            let status = match flag {
              ResponseFlag::UpstreamProtocolError => 502,
              _ => 503,
            };
            sp.answer_or_reset(started, status);
          },
          _ => {},
        }
      }
      if let Some(l) = s.log.as_mut() {
        let now = self.shared.env.monotonic_nanos();
        let t = &mut l.timing;
        match &event {
          ClientEvent::Headers {
            headers,
            end_stream,
          } => {
            t.first_upstream_rx.get_or_insert(now);
            if *end_stream {
              t.last_upstream_rx = Some(now);
            }
            l.record.response_code = super::status_code(headers);
            l.record.response_headers = Some(headers.clone());
          },
          ClientEvent::Informational(_) => {
            t.first_upstream_rx.get_or_insert(now);
          },
          ClientEvent::Data { data, end_stream } => {
            t.first_upstream_rx_body.get_or_insert(now);
            if *end_stream {
              t.last_upstream_rx = Some(now);
            }
            l.record.bytes_received += data.len() as u64;
          },
          ClientEvent::Trailers(trailers) => {
            t.last_upstream_rx = Some(now);
            l.record.response_trailers = Some(trailers.clone());
          },
          ClientEvent::Error(e) => {
            l.record
              .flags
              .set(super::reset_flag(*e, started, false, false));
          },
        }
      }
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
          stats.abort(out, Some(id), super::reset_status(*e).0, started);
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
    self.log_shadow(id, AccessLogType::UpstreamEnd);
    let mut s = self.shadows.swap_remove(i);
    if let Some(sp) = s.span.take() {
      // A gRPC request makes the async client's stream an HTTP/2 one.
      let protocol = if s.stats.grpc { "HTTP/2" } else { "HTTP/1.1" };
      sp.finish(protocol, s.stats.cluster());
    }
    // `UpstreamRequest::cleanUp` undoes the backups, which reach the downstream while the request
    // streams.
    for _ in 0 .. s.backed_up {
      if !s.request_done {
        self.downstream_read_disable(false);
      }
      self.flow_stat(s.stats.cluster_name(), ClusterStat::FlowControlDrained);
    }
    self.disarm(Timer::Shadow(id));
    self.disarm(Timer::UpstreamLog(id));
    match connection {
      Some(true) if s.client.is_http2() => self.park(id, &mut s.client),
      Some(true) => self.actions.push(Action::UpstreamRelease(id)),
      Some(false) => self.actions.push(Action::UpstreamClose(id)),
      None => {},
    }
  }
}
