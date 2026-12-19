//! A whole connection for the `connection` fuzz target: a configuration of many routes and filters,
//! and a downstream, its upstreams and its timers doing what the input says, as Envoy would have
//! the network filter do.

use crate::connection::{Action, Environment, Text, UpstreamFailure, UpstreamId};
use crate::downstream::{
  DownstreamConnection,
  HttpProtocol,
  HttpProtocols,
  RetryLease,
  SocketValue,
  UpstreamHttpOptions,
};
use crate::metrics::{Kind, Update};
use crate::multiplex::ConnectionManager;
use envoy_proxy_dynamic_modules_rust_sdk::abi::{
  envoy_dynamic_module_type_attribute_id as Id,
  envoy_dynamic_module_type_metrics_result as MetricsResult,
  envoy_dynamic_module_type_socket_option_state as State,
};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};

/// The connection manager's configuration, as JSON of the `HttpConnectionManager`.
const CONFIG: &str = r#"{
  "stat_prefix": "fuzz",
  "codec_type": "AUTO",
  "use_remote_address": true,
  "stream_idle_timeout": "5s",
  "request_timeout": "20s",
  "request_headers_timeout": "3s",
  "drain_timeout": "1s",
  "delayed_close_timeout": "1s",
  "common_http_protocol_options": {"idle_timeout": "30s", "max_requests_per_connection": 20},
  "http_protocol_options": {"accept_http_10": true, "allow_chunked_length": true},
  "http2_protocol_options": {"max_concurrent_streams": 16, "allow_connect": true},
  "upgrade_configs": [{"upgrade_type": "websocket"}, {"upgrade_type": "CONNECT"}],
  "path_with_escaped_slashes_action": "UNESCAPE_AND_REDIRECT",
  "normalize_path": true,
  "merge_slashes": true,
  "local_reply_config": {
    "mappers": [{
      "filter": {"status_code_filter": {"comparison": {"op": "EQ", "value": {"default_value": 503, "runtime_key": "k"}}}},
      "status_code": 502,
      "body": {"inline_string": "mapped"}
    }]
  },
  "route_config": {
    "name": "routes",
    "request_headers_to_add": [{"header": {"key": "x-path", "value": "%REQ(:path)%"}}],
    "response_headers_to_remove": ["x-remove"],
    "virtual_hosts": [{
      "name": "all",
      "domains": ["*"],
      "include_attempt_count_in_response": true,
      "retry_policy": {
        "retry_on": "5xx,reset,connect-failure,refused-stream,retriable-status-codes",
        "retriable_status_codes": [409],
        "num_retries": 2,
        "per_try_timeout": "1s",
        "retry_back_off": {"base_interval": "0.01s", "max_interval": "0.05s"}
      },
      "virtual_clusters": [{"name": "posts", "headers": [{"name": ":method", "string_match": {"exact": "POST"}}]}],
      "typed_per_filter_config": {
        "ext_authz": {"@type": "type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute", "disabled": true},
        "ext_proc": {"@type": "type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExtProcPerRoute", "disabled": true}
      },
      "routes": [
        {"match": {"prefix": "/direct"}, "direct_response": {"status": 200, "body": {"inline_string": "direct"}}},
        {"match": {"prefix": "/redirect"}, "redirect": {"path_redirect": "/elsewhere", "response_code": "FOUND"}},
        {"match": {"prefix": "/h2"}, "route": {"cluster": "h2", "timeout": "2s", "idle_timeout": "1s"}},
        {"match": {"prefix": "/auto"}, "route": {"cluster": "auto"}},
        {"match": {"prefix": "/ws"}, "route": {"cluster": "backend"}},
        {"match": {"connect_matcher": {}}, "route": {"cluster": "backend", "upgrade_configs": [{"upgrade_type": "CONNECT", "connect_config": {}}]}},
        {"match": {"prefix": "/mirror"}, "route": {"cluster": "backend", "request_mirror_policies": [{"cluster": "mirror"}, {"cluster": "h2"}]}},
        {"match": {"prefix": "/hedge"}, "route": {
          "cluster": "backend",
          "hedge_policy": {"hedge_on_per_try_timeout": true},
          "retry_policy": {"retry_on": "5xx", "num_retries": 3, "per_try_timeout": "0.2s"}
        }},
        {"match": {"prefix": "/internal"}, "route": {
          "cluster": "backend",
          "internal_redirect_policy": {"max_internal_redirects": 2, "redirect_response_codes": [301, 302, 303, 307]}
        }},
        {"match": {"safe_regex": {"regex": "/re/[a-z]+"}}, "route": {
          "cluster": "backend",
          "regex_rewrite": {"pattern": {"regex": "[a-z]+"}, "substitution": "x"}
        }},
        {"match": {"prefix": "/weighted"}, "route": {
          "weighted_clusters": {"clusters": [{"name": "backend", "weight": 1}, {"name": "h2", "weight": 1}]}
        }},
        {"match": {"prefix": "/grpc", "grpc": {}}, "route": {
          "cluster": "h2",
          "max_stream_duration": {"grpc_timeout_header_max": "2s"}
        }},
        {"match": {"prefix": "/authz"}, "route": {"cluster": "backend"}, "typed_per_filter_config": {
          "ext_authz": {"@type": "type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute", "check_settings": {}}
        }},
        {"match": {"prefix": "/proc"}, "route": {"cluster": "backend"}, "typed_per_filter_config": {
          "ext_proc": {"@type": "type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExtProcPerRoute", "overrides": {}}
        }},
        {"match": {"prefix": "/buffer"}, "route": {"cluster": "backend"}, "typed_per_filter_config": {
          "buffer": {"@type": "type.googleapis.com/envoy.extensions.filters.http.buffer.v3.BufferPerRoute", "buffer": {"max_request_bytes": 64}}
        }},
        {"match": {"prefix": "/", "headers": [{"name": "x-cluster", "string_match": {"exact": "missing"}}]}, "route": {
          "cluster": "missing",
          "cluster_not_found_response_code": "NOT_FOUND"
        }},
        {"match": {"prefix": "/"}, "route": {
          "cluster": "backend",
          "prefix_rewrite": "/p",
          "host_rewrite_literal": "upstream",
          "timeout": "3s"
        }, "request_headers_to_add": [{"header": {"key": "x-route", "value": "%DOWNSTREAM_REMOTE_ADDRESS%"}}]}
      ]
    }]
  },
  "http_filters": [
    {"name": "health_check", "typed_config": {
      "@type": "type.googleapis.com/envoy.extensions.filters.http.health_check.v3.HealthCheck",
      "pass_through_mode": false,
      "headers": [{"name": ":path", "string_match": {"exact": "/healthz"}}]
    }},
    {"name": "cors", "typed_config": {"@type": "type.googleapis.com/envoy.extensions.filters.http.cors.v3.Cors"}},
    {"name": "fault", "typed_config": {
      "@type": "type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault",
      "abort": {"header_abort": {}, "percentage": {"numerator": 100}},
      "delay": {"header_delay": {}, "percentage": {"numerator": 100}},
      "response_rate_limit": {"header_limit": {}, "percentage": {"numerator": 100}}
    }},
    {"name": "local_ratelimit", "typed_config": {
      "@type": "type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit",
      "stat_prefix": "rl",
      "token_bucket": {"max_tokens": 50, "tokens_per_fill": 50, "fill_interval": "1s"},
      "filter_enabled": {"default_value": {"numerator": 100}},
      "filter_enforced": {"default_value": {"numerator": 100}}
    }},
    {"name": "header_mutation", "typed_config": {
      "@type": "type.googleapis.com/envoy.extensions.filters.http.header_mutation.v3.HeaderMutation",
      "mutations": {
        "request_mutations": [{"append": {"header": {"key": "x-mutated", "value": "%REQ(x-in)%"}}}],
        "response_mutations": [{"remove": "x-secret"}]
      }
    }},
    {"name": "grpc_web", "typed_config": {"@type": "type.googleapis.com/envoy.extensions.filters.http.grpc_web.v3.GrpcWeb"}},
    {"name": "grpc_stats", "typed_config": {
      "@type": "type.googleapis.com/envoy.extensions.filters.http.grpc_stats.v3.FilterConfig",
      "stats_for_all_methods": true,
      "enable_upstream_stats": true
    }},
    {"name": "ext_authz", "typed_config": {
      "@type": "type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz",
      "grpc_service": {"envoy_grpc": {"cluster_name": "authz"}, "timeout": "0.5s"},
      "transport_api_version": "V3",
      "with_request_body": {"max_request_bytes": 1024, "allow_partial_message": true}
    }},
    {"name": "ext_proc", "typed_config": {
      "@type": "type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExternalProcessor",
      "grpc_service": {"envoy_grpc": {"cluster_name": "proc"}},
      "message_timeout": "0.5s",
      "processing_mode": {
        "request_header_mode": "SEND",
        "response_header_mode": "SEND",
        "request_body_mode": "STREAMED",
        "response_body_mode": "BUFFERED",
        "request_trailer_mode": "SEND",
        "response_trailer_mode": "SKIP"
      }
    }},
    {"name": "buffer", "typed_config": {
      "@type": "type.googleapis.com/envoy.extensions.filters.http.buffer.v3.Buffer",
      "max_request_bytes": 1048576
    }},
    {"name": "compressor", "typed_config": {
      "@type": "type.googleapis.com/envoy.extensions.filters.http.compressor.v3.Compressor",
      "response_direction_config": {"common_config": {"min_content_length": 4}},
      "compressor_library": {"name": "gzip", "typed_config": {
        "@type": "type.googleapis.com/envoy.extensions.compression.gzip.compressor.v3.Gzip"
      }}
    }},
    {"name": "decompressor", "typed_config": {
      "@type": "type.googleapis.com/envoy.extensions.filters.http.decompressor.v3.Decompressor",
      "decompressor_library": {"name": "gzip", "typed_config": {
        "@type": "type.googleapis.com/envoy.extensions.compression.gzip.decompressor.v3.Gzip"
      }}
    }},
    {"name": "router", "typed_config": {
      "@type": "type.googleapis.com/envoy.extensions.filters.http.router.v3.Router",
      "suppress_envoy_headers": false
    }}
  ]
}"#;

/// The clusters whose upstreams speak HTTP/2 alone, and the one that negotiates its version.
const HTTP2_CLUSTERS: &[&str] = &["h2", "authz", "proc"];
const AUTO_CLUSTER: &str = "auto";

/// The configuration, made once: the connection manager's as Envoy hands it to the module.
static SHARED: LazyLock<Arc<crate::connection::Shared>> = LazyLock::new(|| {
  let bytes = hcm_bytes();
  let mut env = ConfigEnv;
  let node = crate::config::LocalNode::default();
  let config = crate::config_env::scoped(&mut env, || crate::HcmConfig::new(&bytes, &node))
    .unwrap_or_else(|e| panic!("the fuzz configuration does not load: {e}"));
  let crate::HcmConfig { shared, .. } = config;
  let mut shared = Arc::into_inner(shared).expect("only the configuration holds it");
  shared.env = Arc::new(Clock);
  Arc::new(shared)
});

/// The monotonic clock in milliseconds, which only the input moves. It goes on from one run to
/// the next, as the configuration's state does.
static MILLIS: AtomicU64 = AtomicU64::new(0);
/// The clusters' circuit breakers are open.
static BREAKERS_OPEN: AtomicBool = AtomicBool::new(false);
/// Envoy drains the connections.
static DRAINING: AtomicBool = AtomicBool::new(false);

/// The serialized `HttpConnectionManager` of [`CONFIG`], which a `TypedStruct` makes of the JSON.
fn hcm_bytes() -> Vec<u8> {
  use envoy_types::pb::envoy::config::listener::v3::filter::ConfigType;
  use envoy_types::pb::envoy::config::listener::v3::Filter;
  use envoy_types::pb::google::protobuf::Any;
  use prost::Message;
  const HCM: &str = "type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.\
                     v3.HttpConnectionManager";
  let json: serde_json::Value = serde_json::from_str(CONFIG).expect("the configuration is JSON");
  let typed = crate::any::TypedStruct {
    type_url: HCM.to_string(),
    value: Some(json_struct(&json)),
  };
  let mut filter = Filter::default();
  filter.name = "hcm".to_string();
  let mut any = Any::default();
  any.type_url = "type.googleapis.com/xds.type.v3.TypedStruct".to_string();
  any.value = typed.encode_to_vec();
  filter.config_type = Some(ConfigType::TypedConfig(any));
  let filter = filter.encode_to_vec();
  let expanded = crate::typed_struct::expand("envoy.config.listener.v3.Filter", &filter)
    .unwrap_or_else(|e| panic!("the fuzz configuration does not convert: {e}"));
  let filter = Filter::decode(&*expanded).expect("the converted filter decodes");
  match filter.config_type {
    Some(ConfigType::TypedConfig(any)) if any.type_url == HCM => any.value,
    other => panic!("the configuration converts to {other:?}"),
  }
}

fn json_struct(json: &serde_json::Value) -> envoy_types::pb::google::protobuf::Struct {
  use envoy_types::pb::google::protobuf::value::Kind;
  use envoy_types::pb::google::protobuf::{ListValue, Struct, Value};
  fn value(v: &serde_json::Value) -> Value {
    let kind = match v {
      serde_json::Value::Null => Kind::NullValue(0),
      serde_json::Value::Bool(b) => Kind::BoolValue(*b),
      serde_json::Value::Number(n) => Kind::NumberValue(n.as_f64().unwrap_or_default()),
      serde_json::Value::String(s) => Kind::StringValue(s.clone()),
      serde_json::Value::Array(items) => {
        let mut list = ListValue::default();
        list.values = items.iter().map(value).collect();
        Kind::ListValue(list)
      },
      serde_json::Value::Object(o) => Kind::StructValue(object(o)),
    };
    let mut v = Value::default();
    v.kind = Some(kind);
    v
  }
  fn object(o: &serde_json::Map<String, serde_json::Value>) -> Struct {
    let mut s = Struct::default();
    s.fields = o.iter().map(|(k, v)| (k.clone(), value(v))).collect();
    s
  }
  object(json.as_object().expect("the configuration is an object"))
}

/// What Envoy lets the configuration do as it is made: stats, and nothing else.
struct ConfigEnv;

impl crate::config_env::ConfigEnv for ConfigEnv {
  fn define_metric(&mut self, _: Kind, _: &str) -> Result<usize, MetricsResult> {
    Ok(0)
  }

  fn define_root_metric(&mut self, _: Kind, _: &str) -> Result<usize, MetricsResult> {
    Ok(0)
  }

  fn update_metric(&mut self, _: usize, _: Update) -> MetricsResult {
    MetricsResult::Success
  }

  fn load_shed_point(
    &mut self,
    _: &str,
  ) -> Option<Box<dyn envoy_proxy_dynamic_modules_rust_sdk::EnvoyLoadShedPoint>> {
    None
  }

  fn events(&self) -> Option<Arc<crate::config_env::ConfigEvents>> {
    None
  }

  fn generic_secret(&mut self, _: &[u8]) -> Option<Arc<crate::secret::GenericSecret>> {
    None
  }

  fn threads(&mut self) -> Option<Arc<dyn crate::access_log::grpc::Threads>> {
    None
  }
}

/// The clocks of [`MILLIS`], and fixed identifiers.
struct Clock;

impl Environment for Clock {
  fn now_millis(&self) -> u64 {
    1_700_000_000_000 + self.monotonic_millis()
  }

  fn monotonic_millis(&self) -> u64 {
    MILLIS.load(Ordering::Relaxed)
  }

  fn http_date(&self) -> Text {
    Text::from_slice(b"Thu, 01 Jan 2026 00:00:00 GMT")
  }

  fn request_id(&self) -> Text {
    Text::from_slice(b"00000000-0000-4000-8000-000000000000")
  }

  fn random(&self) -> u64 {
    self.monotonic_millis().wrapping_mul(0x9e37_79b9_7f4a_7c15)
  }
}

/// The downstream connection as Envoy shows it, with the circuit breakers and draining of
/// [`BREAKERS_OPEN`] and [`DRAINING`].
struct Downstream;

impl DownstreamConnection for Downstream {
  fn filter_state_bytes(&self, _: &str) -> Option<Vec<u8>> {
    None
  }

  fn filter_state_serialized(&self, _: &str) -> Option<Vec<u8>> {
    None
  }

  fn set_filter_state_bytes(&mut self, _: &str, _: &[u8]) -> bool {
    true
  }

  fn set_filter_state_typed(&mut self, _: &str, _: &[u8]) -> bool {
    true
  }

  fn attribute_string(&self, _: Id) -> Option<Vec<u8>> {
    None
  }

  fn attribute_int(&self, _: Id) -> Option<u64> {
    None
  }

  fn attribute_bool(&self, _: Id) -> Option<bool> {
    None
  }

  fn cluster_exists(&self, name: &str) -> bool {
    name != "missing"
  }

  fn cluster_host_count(&self, _: &str, _: u32) -> Option<(usize, usize, usize)> {
    Some((1, 0, 0))
  }

  fn cluster_upstream_http_protocols(&self, name: &str, _: HttpProtocol) -> Option<HttpProtocols> {
    let protocols: &[HttpProtocol] = if HTTP2_CLUSTERS.contains(&name) {
      &[HttpProtocol::Http2]
    } else if name == AUTO_CLUSTER {
      &[HttpProtocol::Http2, HttpProtocol::Http11]
    } else {
      &[HttpProtocol::Http11]
    };
    Some(protocols.iter().copied().collect())
  }

  fn cluster_upstream_http_protocol_options(&self, _: &str) -> Option<UpstreamHttpOptions> {
    None
  }

  fn acquire_cluster_retry(&mut self, _: &str, _: bool) -> Option<RetryLease> {
    (!BREAKERS_OPEN.load(Ordering::Relaxed)).then(|| RetryLease::Test(Box::new(())))
  }

  fn acquire_cluster_request(&mut self, _: &str, _: bool) -> Option<RetryLease> {
    (!BREAKERS_OPEN.load(Ordering::Relaxed)).then(|| RetryLease::Test(Box::new(())))
  }

  fn cluster_choose_host(
    &mut self,
    _: &str,
    _: &crate::connection::ConnectOptions,
    hosts: &[u64],
  ) -> Option<Result<u64, String>> {
    hosts.first().map(|h| Ok(*h))
  }

  fn upstream_is_draining(&self, _: UpstreamId) -> bool {
    DRAINING.load(Ordering::Relaxed)
  }

  fn new_retry_priority(&mut self, _: &[u8], _: u32) -> Option<u64> {
    None
  }

  fn retry_priority_host_attempted(&mut self, _: u64, _: UpstreamId) {}

  fn delete_retry_priority(&mut self, _: u64) {}

  fn worker_index(&self) -> u32 {
    0
  }

  fn should_drain_close(&mut self, _: f64) -> bool {
    DRAINING.load(Ordering::Relaxed)
  }

  fn health_check_failed(&mut self) -> bool {
    false
  }

  fn overload_action_state(&mut self, _: &str) -> f64 {
    0.0
  }

  fn update_metric(&mut self, _: usize, _: Update) -> MetricsResult {
    MetricsResult::Success
  }

  fn add_upstream_socket_option(&mut self, _: i64, _: i64, _: State, _: &SocketValue) {}
}

/// The input, read a byte at a time: once it runs out, every byte is zero.
struct Input<'a>(&'a [u8]);

impl Input<'_> {
  fn byte(&mut self) -> u8 {
    let Some((&b, rest)) = self.0.split_first() else {
      return 0;
    };
    self.0 = rest;
    b
  }

  fn is_empty(&self) -> bool {
    self.0.is_empty()
  }

  /// The bytes up to the next 0xff 0xfe, or to the end.
  fn chunk(&mut self) -> &[u8] {
    let end = self
      .0
      .windows(2)
      .position(|w| w == [0xff, 0xfe])
      .unwrap_or(self.0.len());
    let (chunk, rest) = self.0.split_at(end);
    self.0 = rest.get(2 ..).unwrap_or_default();
    chunk
  }

  fn pick<T: Copy>(&mut self, items: &[T]) -> Option<T> {
    (!items.is_empty()).then(|| items[usize::from(self.byte()) % items.len()])
  }
}

/// What the network filter keeps of the actions: the upstream connections asked for and not let
/// go of, those that are ready, and the timers armed.
#[derive(Default)]
struct World {
  connecting: Vec<UpstreamId>,
  ready: Vec<UpstreamId>,
  timers: Vec<(u64, u64)>,
  closed: bool,
  /// What went to the downstream, and to the upstreams.
  downstream: Vec<u8>,
  upstream: Vec<u8>,
}

impl World {
  fn take(&mut self, actions: Vec<Action>) {
    for action in actions {
      match action {
        Action::UpstreamConnect { id, .. } => self.connecting.push(id),
        Action::UpstreamRelease(id) | Action::UpstreamPark(id) | Action::UpstreamClose(id) => {
          self.connecting.retain(|c| *c != id);
          self.ready.retain(|c| *c != id);
        },
        Action::SetTimer { token, ms } => {
          self.timers.retain(|(t, _)| *t != token);
          self.timers.push((token, ms));
        },
        Action::CancelTimer(token) => self.timers.retain(|(t, _)| *t != token),
        Action::Close { .. } | Action::Abort { .. } => self.closed = true,
        Action::Downstream(body) => body.write_to(&mut self.downstream),
        Action::Upstream { bytes, .. } => bytes.write_to(&mut self.upstream),
        _ => {},
      }
    }
  }
}

/// Runs a connection through the events of `data`.
pub fn connection(data: &[u8]) {
  run(data);
}

/// [`connection`], which gives what went to the downstream and to the upstreams.
fn run(data: &[u8]) -> (Vec<u8>, Vec<u8>) {
  let shared = SHARED.clone();
  BREAKERS_OPEN.store(false, Ordering::Relaxed);
  DRAINING.store(false, Ordering::Relaxed);
  let advance = |ms: u64| MILLIS.fetch_add(ms, Ordering::Relaxed);
  let mut input = Input(data);
  crate::downstream::scoped(&mut Downstream, || {
    let mut c = ConnectionManager::new(shared);
    let mut world = World::default();
    world.take(c.start());
    let mut steps = 0;
    while !input.is_empty() && !world.closed && steps < 256 {
      steps += 1;
      let op = input.byte();
      let flag = op & 0x10 != 0;
      let actions = match op % 16 {
        0 ..= 3 => {
          let chunk = input.chunk().to_vec();
          c.on_downstream_data(&chunk, flag)
        },
        4 => match input.pick(&world.connecting) {
          Some(id) => {
            world.connecting.retain(|c| *c != id);
            world.ready.push(id);
            if c.upstream_auto(id) {
              c.settle_upstream(id, flag);
            }
            c.on_upstream_ready(id)
          },
          None => Vec::new(),
        },
        5 ..= 7 => match input.pick(&world.ready) {
          Some(id) => {
            let chunk = input.chunk().to_vec();
            c.on_upstream_data(id, &chunk, flag)
          },
          None => Vec::new(),
        },
        8 => match input.pick(&world.ready) {
          Some(id) => {
            world.ready.retain(|c| *c != id);
            c.on_upstream_close(id)
          },
          None => Vec::new(),
        },
        9 => match input.pick(&world.connecting) {
          Some(id) => {
            world.connecting.retain(|c| *c != id);
            let failure = [
              UpstreamFailure::ClusterNotFound,
              UpstreamFailure::NoHealthyUpstream,
              UpstreamFailure::Overflow,
              UpstreamFailure::LocalConnectionFailure,
              UpstreamFailure::RemoteConnectionFailure,
              UpstreamFailure::Timeout,
              UpstreamFailure::PendingTimeout,
            ][usize::from(op >> 4) % 7];
            c.on_upstream_failure(id, failure, "")
          },
          None => Vec::new(),
        },
        10 => match input.pick(&world.connecting) {
          Some(id) => c.on_upstream_pending(id),
          None => Vec::new(),
        },
        11 => match input.pick(&world.timers) {
          Some((token, ms)) => {
            world.timers.retain(|(t, _)| *t != token);
            advance(ms);
            c.on_timer(token)
          },
          None => Vec::new(),
        },
        12 => {
          advance(u64::from(input.byte()) * 10);
          c.poll()
        },
        13 => match input.pick(&world.ready) {
          Some(id) => c.on_upstream_watermark(id, flag),
          None => c.on_downstream_watermark(flag),
        },
        14 => {
          match op >> 5 {
            0 => BREAKERS_OPEN.store(flag, Ordering::Relaxed),
            1 => DRAINING.store(flag, Ordering::Relaxed),
            _ => {},
          }
          c.on_drain(u64::from(input.byte()) * 10)
        },
        _ => {
          world.closed = true;
          c.on_close_event(flag)
        },
      };
      world.take(actions);
      world.take(c.on_filter_events());
    }
    world.take(c.on_close());
    (world.downstream, world.upstream)
  })
}

/// Fuzz targets run without Envoy, which defines these: nothing is logged, and no lease of a
/// circuit breaker is Envoy's.
#[cfg(fuzzing)]
mod envoy {
  use envoy_proxy_dynamic_modules_rust_sdk::abi::{
    envoy_dynamic_module_type_log_level as Level,
    envoy_dynamic_module_type_module_buffer as Buffer,
  };

  #[no_mangle]
  extern "C" fn envoy_dynamic_module_callback_log_v2(_: Level, _: Buffer, _: Buffer, _: u32) {}

  #[no_mangle]
  extern "C" fn envoy_dynamic_module_callback_log_enabled(_: Level) -> bool {
    false
  }

  #[no_mangle]
  extern "C" fn envoy_dynamic_module_callback_network_filter_cluster_resource_release(
    _: *mut std::ffi::c_void,
  ) {
    unreachable!();
  }
}

#[cfg(test)]
mod tests {
  /// The configuration loads, and a request goes up and its response comes back.
  #[test]
  fn a_request_goes_through_the_connection() {
    let mut input = vec![0x00];
    input.extend_from_slice(b"GET / HTTP/1.1\r\nhost: h\r\n\r\n");
    input.extend_from_slice(&[0xff, 0xfe, 0x04, 0x00, 0x05, 0x00]);
    input.extend_from_slice(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok");
    let (down, up) = super::run(&input);
    let (down, up) = (String::from_utf8_lossy(&down), String::from_utf8_lossy(&up));
    assert!(up.starts_with("GET /p HTTP/1.1\r\n"), "{up}");
    assert!(down.starts_with("HTTP/1.1 200 OK\r\n"), "{down}");
    assert!(down.ends_with("\r\n\r\nok"), "{down}");
  }
}
