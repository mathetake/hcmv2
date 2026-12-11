//! Per-stream state shared between the filter chain and the callbacks that filters make while one
//! of their hooks runs. Callbacks reach it through a raw pointer, so it lives in an `Rc<RefCell>`
//! and the chain never holds a borrow across a filter hook.

use crate::headers::HeaderMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
  Decode,
  Encode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderKind {
  RequestHeaders,
  RequestTrailers,
  ResponseHeaders,
  ResponseTrailers,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalReplyRequest {
  pub filter_index: usize,
  pub status: u32,
  pub headers: Vec<(Vec<u8>, Vec<u8>)>,
  pub body: Vec<u8>,
  pub details: String,
}

#[derive(Debug, Default)]
pub struct StreamState {
  pub request_headers: Option<HeaderMap>,
  pub request_trailers: Option<HeaderMap>,
  pub response_headers: Option<HeaderMap>,
  pub response_trailers: Option<HeaderMap>,
  /// The body chunk handed to the running body hook.
  pub current_body: Option<Vec<u8>>,
  /// Set by a filter's `send_response`; the chain acts on it once the hook returns.
  pub local_reply: Option<LocalReplyRequest>,
  /// `continue_decoding`/`continue_encoding` requests, by filter index.
  pub continue_requests: Vec<(Direction, usize)>,
  pub in_local_reply_hook: bool,
  pub completed: bool,
}

impl StreamState {
  pub fn headers(&self, kind: HeaderKind) -> Option<&HeaderMap> {
    match kind {
      HeaderKind::RequestHeaders => self.request_headers.as_ref(),
      HeaderKind::RequestTrailers => self.request_trailers.as_ref(),
      HeaderKind::ResponseHeaders => self.response_headers.as_ref(),
      HeaderKind::ResponseTrailers => self.response_trailers.as_ref(),
    }
  }

  pub fn headers_mut(&mut self, kind: HeaderKind) -> Option<&mut HeaderMap> {
    match kind {
      HeaderKind::RequestHeaders => self.request_headers.as_mut(),
      HeaderKind::RequestTrailers => self.request_trailers.as_mut(),
      HeaderKind::ResponseHeaders => self.response_headers.as_mut(),
      HeaderKind::ResponseTrailers => self.response_trailers.as_mut(),
    }
  }

  /// Whether a filter may still change the stream's course (send a reply, continue iteration).
  pub fn stream_control_allowed(&self) -> bool {
    !self.in_local_reply_hook && !self.completed
  }

  pub fn request_local_reply(&mut self, reply: LocalReplyRequest) {
    if self.stream_control_allowed() && self.local_reply.is_none() {
      self.local_reply = Some(reply);
    }
  }

  pub fn request_continue(&mut self, direction: Direction, filter_index: usize) {
    if self.stream_control_allowed() {
      self.continue_requests.push((direction, filter_index));
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn reply(status: u32) -> LocalReplyRequest {
    LocalReplyRequest {
      filter_index: 0,
      status,
      headers: vec![],
      body: vec![],
      details: String::new(),
    }
  }

  #[test]
  fn header_maps_by_kind() {
    let mut s = StreamState::default();
    assert!(s.headers(HeaderKind::RequestHeaders).is_none());
    s.request_headers = Some(HeaderMap::new());
    s.response_trailers = Some(HeaderMap::new());
    assert!(s.headers(HeaderKind::RequestHeaders).is_some());
    assert!(s.headers(HeaderKind::RequestTrailers).is_none());
    assert!(s.headers(HeaderKind::ResponseHeaders).is_none());
    assert!(s.headers_mut(HeaderKind::ResponseTrailers).is_some());
    assert!(s.headers_mut(HeaderKind::RequestTrailers).is_none());
  }

  #[test]
  fn first_local_reply_wins() {
    let mut s = StreamState::default();
    s.request_local_reply(reply(403));
    s.request_local_reply(reply(500));
    assert_eq!(s.local_reply.as_ref().unwrap().status, 403);
  }

  #[test]
  fn stream_control_blocked_in_local_reply_hook_and_after_completion() {
    let mut s = StreamState {
      in_local_reply_hook: true,
      ..Default::default()
    };
    s.request_local_reply(reply(403));
    s.request_continue(Direction::Decode, 0);
    assert!(s.local_reply.is_none());
    assert!(s.continue_requests.is_empty());

    let mut s = StreamState {
      completed: true,
      ..Default::default()
    };
    s.request_continue(Direction::Encode, 1);
    assert!(s.continue_requests.is_empty());

    let mut s = StreamState::default();
    s.request_continue(Direction::Encode, 1);
    assert_eq!(s.continue_requests, vec![(Direction::Encode, 1)]);
  }
}
