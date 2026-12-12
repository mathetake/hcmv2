//! Filters' HTTP callouts, as the cluster's async client sends them through its router: each goes
//! on its own upstream connection, and the response, or the router's local reply, goes back to the
//! filter that sent it unless its stream ended first.

use super::{
  encode_upstream_headers,
  failure_reply,
  upstream_reset_reply,
  Action,
  ConnectOptions,
  Connection,
  Timer,
  UpstreamFailure,
  UpstreamId,
};
use crate::codec::http1::{ClientEvent, Http1Client};
use crate::codec::{CodecError, StreamId};
use crate::filter::HttpCalloutResult;
use crate::filter_chain::local_reply_headers;
use crate::headers::HeaderMap;
use crate::stream::LocalReplyRequest;

/// `AsyncClientImpl::kBufferLimitForResponse`: a longer response body fails the callout.
const RESPONSE_BUFFER_LIMIT: usize = 32 * 1024 * 1024;

pub(super) struct Callout {
  id: UpstreamId,
  stream: StreamId,
  filter: usize,
  callout_id: u64,
  client: Http1Client,
  /// The request bytes, until the connection is ready.
  pending: Option<Vec<u8>>,
  /// When the request went, from which the router measures the upstream service time.
  sent_ms: u64,
  is_head: bool,
  is_grpc: bool,
  response: Option<HeaderMap>,
  body: Vec<u8>,
  /// The connection could not be had, or closed.
  gone: bool,
}

impl Connection {
  /// Sends the callouts the stream's filters sent, as `AsyncClient::send` does: the router's
  /// timeout starts at once, since the whole request is in.
  pub(super) fn start_callouts(&mut self) {
    let Some(stream) = self.stream.as_mut() else {
      return;
    };
    let requests = std::mem::take(&mut stream.chain.state_mut().callouts);
    let stream = stream.id;
    for request in requests {
      let mut headers = request.headers;
      // `AsyncStreamImpl::sendHeaders`, then the router, which the async client's configuration
      // lets add its headers.
      headers.set_in_place(b"x-envoy-internal", b"true");
      if let Some(local) = self.downstream.local {
        headers.append_value(b"x-forwarded-for", local.ip().to_string().as_bytes(), b",");
      }
      if request.timeout_ms > 0 {
        headers.set_in_place(
          b"x-envoy-expected-rq-timeout-ms",
          request.timeout_ms.to_string().as_bytes(),
        );
      }
      let mut client = Http1Client::default();
      let mut bytes = Vec::new();
      let headers_only = request.body.is_empty();
      encode_upstream_headers(
        &mut client,
        &*self.shared.env,
        &headers,
        headers_only,
        &mut bytes,
      );
      if !headers_only {
        client.encode_request_data(&request.body, true, &mut bytes);
      }
      self.next_upstream_id += 1;
      let id = self.next_upstream_id;
      self.actions.push(Action::UpstreamConnect {
        id,
        cluster: request.cluster,
        options: ConnectOptions::default(),
      });
      if request.timeout_ms > 0 {
        self.arm(Timer::Callout(id), request.timeout_ms);
      }
      self.callouts.push(Callout {
        id,
        stream,
        filter: request.filter,
        callout_id: request.callout_id,
        client,
        pending: Some(bytes),
        sent_ms: self.shared.env.now_millis(),
        is_head: headers.get(b":method") == Some(b"HEAD"),
        is_grpc: crate::router::is_grpc_request(&headers),
        response: None,
        body: Vec::new(),
        gone: false,
      });
    }
  }

  /// The stream's filters are gone, and their callouts with them, without results.
  pub(super) fn cancel_callouts(&mut self, stream: StreamId) {
    let ids: Vec<UpstreamId> = self
      .callouts
      .iter()
      .filter(|c| c.stream == stream)
      .map(|c| c.id)
      .collect();
    for id in ids {
      self.end_callout(id, false);
    }
  }

  pub(super) fn is_callout(&self, id: UpstreamId) -> bool {
    self.callouts.iter().any(|c| c.id == id)
  }

  pub(super) fn on_callout_ready(&mut self, id: UpstreamId) {
    if let Some(c) = self.callouts.iter_mut().find(|c| c.id == id) {
      let bytes = c.pending.take().unwrap_or_default();
      if !bytes.is_empty() {
        self.actions.push(Action::Upstream { id, bytes });
      }
    }
  }

  /// The callout's connection could not be had: the router replies.
  pub(super) fn on_callout_failure(
    &mut self,
    id: UpstreamId,
    failure: UpstreamFailure,
    transport_failure_reason: &str,
  ) {
    let Some(c) = self.callouts.iter_mut().find(|c| c.id == id) else {
      return;
    };
    c.gone = true;
    let mut reply = failure_reply(failure, transport_failure_reason, 503, false);
    if matches!(failure, UpstreamFailure::Overflow) {
      reply
        .headers
        .push((b"x-envoy-overloaded".to_vec(), b"true".to_vec()));
    }
    self.callout_reply(id, reply);
  }

  pub(super) fn on_callout_data(&mut self, id: UpstreamId, data: &[u8], end_stream: bool) {
    if let Some(c) = self.callouts.iter_mut().find(|c| c.id == id) {
      c.client.dispatch(data, end_stream);
    }
    self.read_callout(id);
  }

  pub(super) fn on_callout_close(&mut self, id: UpstreamId) {
    if let Some(c) = self.callouts.iter_mut().find(|c| c.id == id) {
      c.gone = true;
      c.client.dispatch(&[], true);
    }
    self.read_callout(id);
    if self.is_callout(id) {
      self.callout_reset(id, CodecError::PrematureClose);
    }
  }

  /// The router's route timeout: a 504 before the response starts, a reset after.
  pub(super) fn on_callout_timeout(&mut self, id: UpstreamId) {
    if self
      .callouts
      .iter()
      .any(|c| c.id == id && c.response.is_some())
    {
      self.finish_callout(id, false, HttpCalloutResult::Reset);
    } else {
      let reply = super::router_reply(
        504,
        "upstream request timeout".to_string(),
        "response_timeout".to_string(),
      );
      self.callout_reply(id, reply);
    }
  }

  fn read_callout(&mut self, id: UpstreamId) {
    while let Some(c) = self.callouts.iter_mut().find(|c| c.id == id) {
      let Some(event) = c.client.poll() else {
        return;
      };
      match event {
        ClientEvent::Informational(_) => {},
        ClientEvent::Headers {
          mut headers,
          end_stream,
        } => {
          let elapsed = self.shared.env.now_millis().saturating_sub(c.sent_ms);
          headers.set_in_place(
            b"x-envoy-upstream-service-time",
            elapsed.to_string().as_bytes(),
          );
          c.response = Some(headers);
          if end_stream {
            self.callout_done(id);
            return;
          }
        },
        ClientEvent::Data { data, end_stream } => {
          if c.body.len() + data.len() > RESPONSE_BUFFER_LIMIT {
            self.finish_callout(id, false, HttpCalloutResult::ExceedResponseBufferLimit);
            return;
          }
          c.body.extend_from_slice(&data);
          if end_stream {
            self.callout_done(id);
            return;
          }
        },
        ClientEvent::Trailers(_) => {
          self.callout_done(id);
          return;
        },
        ClientEvent::Error(e) => {
          self.callout_reset(id, e);
          return;
        },
      }
    }
  }

  /// The response is complete.
  fn callout_done(&mut self, id: UpstreamId) {
    let Some(c) = self.callouts.iter_mut().find(|c| c.id == id) else {
      return;
    };
    let reusable = c.client.reusable();
    let headers = c.response.take().unwrap_or_default();
    let body = std::mem::take(&mut c.body);
    self.finish_callout(id, reusable, HttpCalloutResult::Success { headers, body });
  }

  /// The upstream reset the callout, which the router turns into a reply until the response
  /// starts.
  fn callout_reset(&mut self, id: UpstreamId, e: CodecError) {
    if self
      .callouts
      .iter()
      .any(|c| c.id == id && c.response.is_some())
    {
      self.finish_callout(id, false, HttpCalloutResult::Reset);
      return;
    }
    let (status, reason) = if e == CodecError::PrematureClose {
      (503, "connection termination")
    } else {
      (502, "protocol error")
    };
    let reply = upstream_reset_reply(status, reason, "", false, false);
    self.callout_reply(id, reply);
  }

  /// Ends the callout with the router's local reply, as the async stream's `sendLocalReply`
  /// builds it with the default local reply configuration.
  fn callout_reply(&mut self, id: UpstreamId, reply: LocalReplyRequest) {
    let Some(c) = self.callouts.iter().find(|c| c.id == id) else {
      return;
    };
    let grpc = c.is_grpc.then_some(c.is_head);
    let (headers, mut body) = local_reply_headers(
      &reply,
      grpc,
      &mut (),
      |_, _| {},
      |_, _, _, _| b"text/plain".to_vec(),
    );
    if c.is_head || grpc.is_some() {
      body.clear();
    }
    self.finish_callout(id, false, HttpCalloutResult::Success { headers, body });
  }

  /// Forgets the callout, letting go of its connection, and gives its result to the filter that
  /// sent it.
  fn finish_callout(&mut self, id: UpstreamId, reusable: bool, result: HttpCalloutResult) {
    let Some(c) = self.end_callout(id, reusable) else {
      return;
    };
    if self.closed {
      return;
    }
    if let Some(s) = self.stream.as_mut().filter(|s| s.id == c.stream) {
      let out = s.chain.on_http_callout_done(c.filter, c.callout_id, result);
      self.apply(out);
      self.maybe_finish();
      if self.stream.is_none() {
        self.pump();
      }
    }
  }

  /// Forgets the callout; its connection, unless gone, is released if `reusable` and closed
  /// otherwise.
  fn end_callout(&mut self, id: UpstreamId, reusable: bool) -> Option<Callout> {
    let i = self.callouts.iter().position(|c| c.id == id)?;
    let c = self.callouts.swap_remove(i);
    self.disarm(Timer::Callout(id));
    if !c.gone {
      self.actions.push(
        if reusable {
          Action::UpstreamRelease(id)
        } else {
          Action::UpstreamClose(id)
        },
      );
    }
    Some(c)
  }
}
