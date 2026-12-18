use super::testing::{Call as Did, FakeThreads};
use super::*;
use envoy_types::pb::envoy::service::accesslog::v3::stream_access_logs_message::LogEntries;
use envoy_types::pb::envoy::service::accesslog::v3::StreamAccessLogsMessage;
use prost::Message;
use std::sync::atomic::Ordering::Relaxed;

const STATS: Stats = Stats {
  logs_written: Some(1),
  logs_dropped: Some(2),
  grpc_entries_flushed: Some(3),
  grpc_entries_flush_failed: Some(4),
};

fn streaming(threads: &Arc<FakeThreads>, max_buffer_bytes: u64) -> Arc<Logger> {
  streaming_checked(threads, max_buffer_bytes, true)
}

fn streaming_checked(
  threads: &Arc<FakeThreads>,
  max_buffer_bytes: u64,
  checked: bool,
) -> Arc<Logger> {
  Arc::new(Logger::new(
    threads.clone(),
    Settings {
      grpc_service: b"service".to_vec(),
      service: "envoy.service.accesslog.v3.AccessLogService",
      method: "StreamAccessLogs",
      retry_policy: Vec::new(),
      call: Call::Streaming {
        // A node with the ID `n`, and the log name `l`.
        identifier: [&[10, 3, 10, 1, b'n'][..], &[18, 1, b'l']].concat(),
        entries_field: 2,
      },
      flush_interval: Duration::from_millis(1000),
      max_buffer_bytes,
      checked,
      stats: STATS,
    },
  ))
}

/// An `HTTPAccessLogEntry` with this route name, serialized.
fn entry(route: &str) -> Vec<u8> {
  use envoy_types::pb::envoy::data::accesslog::v3::{AccessLogCommon, HttpAccessLogEntry};
  crate::with(|e: &mut HttpAccessLogEntry| {
    e.common_properties = Some(crate::with(|c: &mut AccessLogCommon| {
      c.route_name = route.to_string()
    }))
  })
  .encode_to_vec()
}

/// A message sent: the log name if it identifies the server, and the route names of its entries.
fn sent(message: &[u8]) -> (Option<String>, Vec<String>) {
  let m = StreamAccessLogsMessage::decode(message).unwrap();
  let routes = match m.log_entries {
    Some(LogEntries::HttpLogs(h)) => h
      .log_entry
      .iter()
      .map(|e| e.common_properties.as_ref().unwrap().route_name.clone())
      .collect(),
    _ => Vec::new(),
  };
  (m.identifier.map(|i| i.log_name), routes)
}

#[test]
fn a_full_batch_goes_at_once_and_the_first_message_of_a_stream_identifies_the_server() {
  let threads = Arc::new(FakeThreads::default());
  let logger = streaming(&threads, 1);
  logger.log(entry("a"));
  let calls = threads.take();
  assert_eq!(calls[.. 2], [Did::NewTimer(1), Did::EnableTimer(1, 1000)]);
  assert_eq!(calls[2], Did::Count(1, 1));
  assert_eq!(
    calls[3],
    Did::Start("envoy.service.accesslog.v3.AccessLogService/StreamAccessLogs".to_string())
  );
  let Did::Send(2, message, false) = &calls[4] else {
    panic!("{calls:?}");
  };
  assert_eq!(
    sent(message),
    (Some("l".to_string()), vec!["a".to_string()])
  );
  let m = StreamAccessLogsMessage::decode(&message[..]).unwrap();
  assert_eq!(m.identifier.unwrap().node.unwrap().id, "n");
  assert_eq!(calls[5 ..], [Did::Count(3, 1)]);
  logger.log(entry("b"));
  let calls = threads.take();
  let Did::Send(2, message, false) = &calls[1] else {
    panic!("{calls:?}");
  };
  assert_eq!(sent(message), (None, vec!["b".to_string()]));
}

#[test]
fn the_flush_timer_sends_what_gathered_and_is_enabled_again() {
  let threads = Arc::new(FakeThreads::default());
  let logger = streaming(&threads, 16384);
  logger.log(entry("a"));
  logger.log(entry("b"));
  assert!(!threads
    .take()
    .iter()
    .any(|c| matches!(c, Did::Send(..) | Did::Start(_))));
  assert!(!logger.on_timer(7));
  assert!(logger.on_timer(1));
  let calls = threads.take();
  let Did::Send(_, message, false) = &calls[1] else {
    panic!("{calls:?}");
  };
  assert_eq!(
    sent(message),
    (
      Some("l".to_string()),
      vec!["a".to_string(), "b".to_string()]
    )
  );
  assert_eq!(calls[2 ..], [Did::Count(3, 2), Did::EnableTimer(1, 1000)]);
  // Nothing to send: the timer is only enabled again.
  assert!(logger.on_timer(1));
  assert_eq!(threads.take(), [Did::EnableTimer(1, 1000)]);
}

#[test]
fn a_stream_above_its_watermark_keeps_the_batch() {
  let threads = Arc::new(FakeThreads::default());
  let logger = streaming(&threads, 16384);
  logger.log(entry("a"));
  threads.above.store(true, Relaxed);
  assert!(logger.on_timer(1));
  let calls = threads.take();
  assert!(calls.contains(&Did::Count(4, 1)), "{calls:?}");
  assert!(!calls.iter().any(|c| matches!(c, Did::Send(..))));
  threads.above.store(false, Relaxed);
  logger.log(entry("b"));
  assert!(logger.on_timer(1));
  let calls = threads.take();
  let Did::Send(2, message, false) = &calls[1] else {
    panic!("{calls:?}");
  };
  // The stream started for the first flush is open, so the server is not identified again.
  assert_eq!(
    sent(message),
    (None, vec!["a".to_string(), "b".to_string()])
  );
}

#[test]
fn a_stream_that_fails_or_closes_is_started_again_with_the_server_identified() {
  let threads = Arc::new(FakeThreads::default());
  let logger = streaming(&threads, 1);
  threads.failing.store(true, Relaxed);
  logger.log(entry("a"));
  assert!(threads.take().contains(&Did::Count(4, 1)));
  threads.failing.store(false, Relaxed);
  // The full batch goes before the entry is added.
  logger.log(entry("b"));
  let sends: Vec<_> = threads
    .take()
    .into_iter()
    .filter_map(|c| match c {
      Did::Send(s, m, false) => Some((s, sent(&m))),
      _ => None,
    })
    .collect();
  assert_eq!(
    sends,
    [
      (2, (Some("l".to_string()), vec!["a".to_string()])),
      (2, (None, vec!["b".to_string()]))
    ]
  );
  assert!(!logger.on_stream_close(99, 14));
  assert!(logger.on_stream_close(2, 14));
  logger.log(entry("c"));
  let calls = threads.take();
  assert!(matches!(calls[1], Did::Start(_)), "{calls:?}");
  let Did::Send(_, message, false) = &calls[2] else {
    panic!("{calls:?}");
  };
  assert_eq!(
    sent(message),
    (Some("l".to_string()), vec!["c".to_string()])
  );
  // A stream whose close is not told yet is started again.
  let Did::Send(stream, ..) = calls[2].clone() else {
    unreachable!()
  };
  threads.closed.lock().unwrap().push(stream);
  logger.log(entry("d"));
  let calls = threads.take();
  let Did::Send(new, message, false) = &calls[2] else {
    panic!("{calls:?}");
  };
  assert_ne!(*new, stream);
  assert_eq!(
    sent(message),
    (Some("l".to_string()), vec!["d".to_string()])
  );
  assert!(!logger.on_stream_close(stream, 0));
}

#[test]
fn entries_are_dropped_while_a_full_batch_cannot_go() {
  let threads = Arc::new(FakeThreads::default());
  let logger = streaming(&threads, 1);
  threads.above.store(true, Relaxed);
  logger.log(entry("a"));
  logger.log(entry("b"));
  let counts: Vec<_> = threads
    .take()
    .into_iter()
    .filter(|c| matches!(c, Did::Count(..)))
    .collect();
  assert_eq!(
    counts,
    [
      Did::Count(1, 1),
      Did::Count(4, 1),
      Did::Count(4, 1),
      Did::Count(2, 1)
    ]
  );
}

#[test]
fn tcp_entries_are_kept_while_a_full_batch_cannot_go() {
  let threads = Arc::new(FakeThreads::default());
  let logger = streaming_checked(&threads, 1, false);
  threads.above.store(true, Relaxed);
  logger.log(entry("a"));
  logger.log(entry("b"));
  threads.above.store(false, Relaxed);
  logger.log(entry("c"));
  let calls = threads.take();
  // Each flush fails until the stream takes the three in one message, and no entry counts as
  // written or dropped.
  let counts: Vec<_> = calls
    .iter()
    .filter(|c| matches!(c, Did::Count(..)))
    .collect();
  assert_eq!(
    counts,
    [&Did::Count(4, 1), &Did::Count(4, 2), &Did::Count(3, 3)]
  );
  assert_eq!(
    calls.iter().filter(|c| matches!(c, Did::Send(..))).count(),
    1
  );
}

#[test]
fn a_buffer_of_0_bytes_sends_each_entry() {
  let threads = Arc::new(FakeThreads::default());
  let logger = streaming(&threads, 0);
  logger.log(entry("a"));
  assert!(threads.take().iter().any(|c| matches!(c, Did::Send(..))));
}

fn unary(threads: &Arc<FakeThreads>) -> Arc<Logger> {
  Arc::new(Logger::new(
    threads.clone(),
    Settings {
      grpc_service: Vec::new(),
      service: "opentelemetry.proto.collector.logs.v1.LogsService",
      method: "Export",
      retry_policy: Vec::new(),
      call: Call::Unary {
        resource: vec![10, 0],
        schema_url: "s".to_string(),
        stats: Stats {
          logs_written: Some(5),
          logs_dropped: Some(6),
          grpc_entries_flushed: Some(7),
          grpc_entries_flush_failed: Some(8),
        },
      },
      flush_interval: Duration::from_millis(1000),
      max_buffer_bytes: 1,
      checked: true,
      stats: Stats::default(),
    },
  ))
}

#[test]
fn a_unary_call_counts_what_its_response_says() {
  let threads = Arc::new(FakeThreads::default());
  let logger = unary(&threads);
  logger.log(vec![1, 2]);
  let calls = threads.take();
  let Did::Send(stream, message, true) = &calls[3] else {
    panic!("{calls:?}");
  };
  // One `ResourceLogs` of the resource, a `ScopeLogs` of the record, and the schema.
  assert_eq!(
    message,
    &[10, 13, 10, 2, 10, 0, 18, 4, 18, 2, 1, 2, 26, 1, b's']
  );
  // A response that rejects one of the record.
  assert!(logger.on_stream_message(*stream, &[10, 2, 8, 1]));
  assert!(logger.on_stream_close(*stream, 0));
  assert_eq!(threads.take(), [Did::Count(6, 1)]);
  logger.log(vec![1]);
  logger.log(vec![2]);
  let streams: Vec<u64> = threads
    .take()
    .into_iter()
    .filter_map(|c| match c {
      Did::Send(s, ..) => Some(s),
      _ => None,
    })
    .collect();
  assert!(logger.on_stream_message(streams[0], &[]));
  assert!(logger.on_stream_close(streams[0], 0));
  // Without a response, the call failed.
  assert!(logger.on_stream_close(streams[1], 0));
  assert_eq!(threads.take(), [Did::Count(5, 1), Did::Count(6, 1)]);
  logger.log(vec![3]);
  let Some(Did::Send(stream, ..)) = threads.take().pop() else {
    panic!()
  };
  assert!(logger.on_stream_message(stream, &[]));
  assert!(logger.on_stream_close(stream, 14));
  assert_eq!(threads.take(), [Did::Count(6, 1)]);
  threads.failing.store(true, Relaxed);
  logger.log(vec![4]);
  assert!(threads.take().contains(&Did::Count(6, 1)));
}

#[test]
fn loggers_of_a_key_are_shared_by_the_configuration() {
  let threads: Arc<dyn Threads> = Arc::new(FakeThreads::default());
  let other: Arc<dyn Threads> = Arc::new(FakeThreads::default());
  let settings = || Settings {
    grpc_service: Vec::new(),
    service: "s",
    method: "m",
    retry_policy: Vec::new(),
    call: Call::Streaming {
      identifier: Vec::new(),
      entries_field: 2,
    },
    flush_interval: Duration::from_millis(1),
    max_buffer_bytes: 1,
    checked: true,
    stats: Stats::default(),
  };
  let a = Logger::shared(threads.clone(), b"k".to_vec(), settings);
  let b = Logger::shared(threads.clone(), b"k".to_vec(), || unreachable!());
  assert!(Arc::ptr_eq(&a, &b));
  assert!(!Arc::ptr_eq(
    &a,
    &Logger::shared(threads.clone(), b"j".to_vec(), settings)
  ));
  assert!(!Arc::ptr_eq(
    &a,
    &Logger::shared(other, b"k".to_vec(), settings)
  ));
}

#[test]
fn batches_of_loggers_that_are_gone_go_with_the_next_logger() {
  let threads = Arc::new(FakeThreads::default());
  let gone = streaming(&threads, 16384);
  gone.log(entry("a"));
  let id = gone.id;
  drop(gone);
  streaming(&threads, 16384).log(entry("b"));
  assert!(BATCHES.with(|b| !b.borrow().contains_key(&id)));
}
