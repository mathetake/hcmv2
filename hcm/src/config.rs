//! The JSON configuration of HCM v2, passed as the network filter's `filter_config`. Field names
//! follow `HttpConnectionManager` and `DynamicModuleFilter` so existing configuration ports with
//! few edits.

use serde::Deserialize;

#[derive(Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Config {
  #[serde(default)]
  pub stat_prefix: String,
  /// The `server` response header. Defaults to `envoy`.
  #[serde(default = "default_server_name")]
  pub server_name: String,
  /// The upstream cluster, set on the connection for the `tcp_proxy` filter that follows.
  #[serde(default)]
  pub cluster: Option<String>,
  #[serde(default)]
  pub http_filters: Vec<HttpFilter>,
  #[serde(default = "default_true")]
  pub generate_request_id: bool,
  #[serde(default = "default_max_request_headers_kb")]
  pub max_request_headers_kb: u32,
  #[serde(default = "default_max_request_headers_count")]
  pub max_request_headers_count: u32,
  /// How long the connection waits for the client to close first after an error reply, like the
  /// HTTP connection manager's `delayed_close_timeout`. Zero closes right after the reply.
  #[serde(default = "default_delayed_close_timeout_ms")]
  pub delayed_close_timeout_ms: u64,
}

#[derive(Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct HttpFilter {
  pub dynamic_module_config: DynamicModuleConfig,
  pub filter_name: String,
  /// A string is passed to the module as is (like a `StringValue`); any other JSON value is passed
  /// serialized (like a `Struct`).
  #[serde(default)]
  pub filter_config: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DynamicModuleConfig {
  pub name: String,
  #[serde(default)]
  pub do_not_close: bool,
  #[serde(default)]
  pub load_globally: bool,
}

fn default_server_name() -> String {
  "envoy".to_string()
}

fn default_true() -> bool {
  true
}

fn default_max_request_headers_kb() -> u32 {
  60
}

fn default_delayed_close_timeout_ms() -> u64 {
  1000
}

fn default_max_request_headers_count() -> u32 {
  100
}

impl Config {
  pub fn parse(bytes: &[u8]) -> Result<Self, String> {
    if bytes.iter().all(u8::is_ascii_whitespace) {
      return Self::parse(b"{}");
    }
    serde_json::from_slice(bytes).map_err(|e| format!("invalid hcm_v2 configuration: {e}"))
  }
}

impl HttpFilter {
  pub fn filter_config_bytes(&self) -> Vec<u8> {
    match &self.filter_config {
      None => Vec::new(),
      Some(serde_json::Value::String(s)) => s.as_bytes().to_vec(),
      Some(v) => serde_json::to_vec(v).unwrap_or_default(),
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn defaults() {
    let c = Config::parse(b"").unwrap();
    assert_eq!(c.server_name, "envoy");
    assert!(c.generate_request_id);
    assert_eq!(c.max_request_headers_kb, 60);
    assert_eq!(c.max_request_headers_count, 100);
    assert_eq!(c.delayed_close_timeout_ms, 1000);
    assert!(c.http_filters.is_empty());
    assert_eq!(c.cluster, None);
  }

  #[test]
  fn full_config() {
    let c = Config::parse(
      br#"{
        "stat_prefix": "ingress",
        "cluster": "backend",
        "delayed_close_timeout_ms": 0,
        "http_filters": [
          {"dynamic_module_config": {"name": "m", "do_not_close": true},
           "filter_name": "f", "filter_config": "raw"},
          {"dynamic_module_config": {"name": "n"}, "filter_name": "g",
           "filter_config": {"a": [1, 2]}},
          {"dynamic_module_config": {"name": "o"}, "filter_name": "h"}
        ]
      }"#,
    )
    .unwrap();
    assert_eq!(c.cluster.as_deref(), Some("backend"));
    assert_eq!(c.delayed_close_timeout_ms, 0);
    assert!(c.http_filters[0].dynamic_module_config.do_not_close);
    assert!(!c.http_filters[0].dynamic_module_config.load_globally);
    assert_eq!(c.http_filters[0].filter_config_bytes(), b"raw");
    assert_eq!(c.http_filters[1].filter_config_bytes(), br#"{"a":[1,2]}"#);
    assert_eq!(c.http_filters[2].filter_config_bytes(), b"");
  }

  #[test]
  fn rejects_unknown_fields_and_bad_json() {
    assert!(Config::parse(br#"{"unknown": 1}"#).is_err());
    assert!(Config::parse(br#"{"http_filters": [{"filter_name": "x"}]}"#).is_err());
    assert!(Config::parse(b"{").is_err());
  }
}
