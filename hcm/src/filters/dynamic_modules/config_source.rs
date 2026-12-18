//! The `ConfigSource` that a module names where a generic secret comes from, which the ABI takes
//! as JSON. It is read as `MessageUtil::loadFromJsonNoThrow` reads it, for the fields that name a
//! file, ADS or a gRPC or REST service of clusters. Any other field makes it no config source: one
//! that the message does not have as in Envoy, and one that is not read here so that none is
//! dropped without a word.

use envoy_types::pb::envoy::config::core::v3 as core;
use envoy_types::pb::google::protobuf::{DoubleValue, Duration, UInt32Value};
use envoy_types::pb::xds::core::v3::Authority;
use serde_json::{Map, Value};

/// The fields of a JSON object by their names in the `.proto`: JSON has a field by that name or
/// by its lowerCamelCase one. A `null` is a field that is not set.
fn fields(value: &Value) -> Option<Vec<(String, &Value)>> {
  let object: &Map<String, Value> = value.as_object()?;
  let mut out = Vec::with_capacity(object.len());
  for (name, value) in object {
    if value.is_null() {
      continue;
    }
    // A name with an underscore is the `.proto`'s or none.
    let mut snake = String::with_capacity(name.len() + 4);
    let camel = !name.contains('_');
    for c in name.chars() {
      if camel && c.is_ascii_uppercase() {
        snake.push('_');
        snake.push(c.to_ascii_lowercase());
      } else {
        snake.push(c);
      }
    }
    out.push((snake, value));
  }
  Some(out)
}

fn string(value: &Value) -> Option<String> {
  value.as_str().map(str::to_string)
}

/// An enum by the name of its value, in any case as Envoy reads it, or by its number.
fn enumeration(value: &Value, by_name: impl Fn(&str) -> Option<i32>) -> Option<i32> {
  match value {
    Value::String(name) => by_name(&name.to_ascii_uppercase()),
    Value::Number(n) => i32::try_from(n.as_i64()?).ok(),
    _ => None,
  }
}

fn api_version(value: &Value) -> Option<i32> {
  enumeration(value, |name| {
    core::ApiVersion::from_str_name(name).map(|v| v as i32)
  })
}

/// A `google.protobuf.Duration`: seconds with up to nine digits of a fraction, then `s`.
fn duration(value: &Value) -> Option<Duration> {
  let text = value.as_str()?.strip_suffix('s')?;
  let (negative, text) = match text.strip_prefix('-') {
    Some(rest) => (true, rest),
    None => (false, text),
  };
  let (seconds, fraction) = text.split_once('.').unwrap_or((text, ""));
  let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
  if !digits(seconds) || fraction.len() > 9 || (text.contains('.') && !digits(fraction)) {
    return None;
  }
  let seconds: i64 = seconds.parse().ok()?;
  let nanos: i32 = format!("{fraction:0<9}").parse().ok()?;
  let sign = if negative { -1 } else { 1 };
  Some(crate::with(|d: &mut Duration| {
    d.seconds = sign * seconds;
    d.nanos = sign as i32 * nanos;
  }))
}

fn list<T>(value: &Value, item: impl Fn(&Value) -> Option<T>) -> Option<Vec<T>> {
  value.as_array()?.iter().map(item).collect()
}

fn grpc_service(value: &Value) -> Option<core::GrpcService> {
  let mut service = core::GrpcService::default();
  for (name, value) in fields(value)? {
    match name.as_str() {
      "envoy_grpc" => {
        let mut envoy_grpc = core::grpc_service::EnvoyGrpc::default();
        for (name, value) in fields(value)? {
          match name.as_str() {
            "cluster_name" => envoy_grpc.cluster_name = string(value)?,
            "authority" => envoy_grpc.authority = string(value)?,
            "skip_envoy_headers" => envoy_grpc.skip_envoy_headers = value.as_bool()?,
            _ => return None,
          }
        }
        service.target_specifier = Some(core::grpc_service::TargetSpecifier::EnvoyGrpc(envoy_grpc));
      },
      "timeout" => service.timeout = Some(duration(value)?),
      "initial_metadata" => {
        service.initial_metadata = list(value, |header| {
          let mut out = core::HeaderValue::default();
          for (name, value) in fields(header)? {
            match name.as_str() {
              "key" => out.key = string(value)?,
              "value" => out.value = string(value)?,
              _ => return None,
            }
          }
          Some(out)
        })?;
      },
      _ => return None,
    }
  }
  Some(service)
}

fn api_config_source(value: &Value) -> Option<core::ApiConfigSource> {
  use core::api_config_source::ApiType;
  let mut api = core::ApiConfigSource::default();
  for (name, value) in fields(value)? {
    match name.as_str() {
      "api_type" => {
        api.api_type = enumeration(value, |name| ApiType::from_str_name(name).map(|t| t as i32))?;
      },
      "transport_api_version" => api.transport_api_version = api_version(value)?,
      "cluster_names" => api.cluster_names = list(value, string)?,
      "grpc_services" => api.grpc_services = list(value, grpc_service)?,
      "refresh_delay" => api.refresh_delay = Some(duration(value)?),
      "request_timeout" => api.request_timeout = Some(duration(value)?),
      "rate_limit_settings" => {
        let mut settings = core::RateLimitSettings::default();
        for (name, value) in fields(value)? {
          match name.as_str() {
            "max_tokens" => {
              let value = u32::try_from(value.as_u64()?).ok()?;
              settings.max_tokens = Some(crate::with(|v: &mut UInt32Value| v.value = value));
            },
            "fill_rate" => {
              let value = value.as_f64()?;
              settings.fill_rate = Some(crate::with(|v: &mut DoubleValue| v.value = value));
            },
            _ => return None,
          }
        }
        api.rate_limit_settings = Some(settings);
      },
      "set_node_on_first_message_only" => api.set_node_on_first_message_only = value.as_bool()?,
      _ => return None,
    }
  }
  Some(api)
}

fn path_config_source(value: &Value) -> Option<core::PathConfigSource> {
  let mut source = core::PathConfigSource::default();
  for (name, value) in fields(value)? {
    match name.as_str() {
      "path" => source.path = string(value)?,
      "watched_directory" => {
        let mut directory = core::WatchedDirectory::default();
        for (name, value) in fields(value)? {
          match name.as_str() {
            "path" => directory.path = string(value)?,
            "watch_modify" => directory.watch_modify = value.as_bool()?,
            _ => return None,
          }
        }
        source.watched_directory = Some(directory);
      },
      _ => return None,
    }
  }
  Some(source)
}

/// The `ConfigSource` of `json`, if it is one and has no field but those read here.
pub fn from_json(json: &[u8]) -> Option<core::ConfigSource> {
  use core::config_source::ConfigSourceSpecifier as Specifier;
  let value: Value = serde_json::from_slice(json).ok()?;
  let mut source = core::ConfigSource::default();
  for (name, value) in fields(&value)? {
    // The members of the oneof, of which JSON sets one.
    let specifier = match name.as_str() {
      "path_config_source" => Specifier::PathConfigSource(path_config_source(value)?),
      "api_config_source" => Specifier::ApiConfigSource(api_config_source(value)?),
      "ads" => {
        if !fields(value)?.is_empty() {
          return None;
        }
        Specifier::Ads(core::AggregatedConfigSource::default())
      },
      "self" => {
        let mut this = core::SelfConfigSource::default();
        for (name, value) in fields(value)? {
          match name.as_str() {
            "transport_api_version" => this.transport_api_version = api_version(value)?,
            _ => return None,
          }
        }
        Specifier::Self_(this)
      },
      "authorities" => {
        source.authorities = list(value, |authority| {
          let mut out = Authority::default();
          for (name, value) in fields(authority)? {
            match name.as_str() {
              "name" => out.name = string(value)?,
              _ => return None,
            }
          }
          Some(out)
        })?;
        continue;
      },
      "initial_fetch_timeout" => {
        source.initial_fetch_timeout = Some(duration(value)?);
        continue;
      },
      "resource_api_version" => {
        source.resource_api_version = api_version(value)?;
        continue;
      },
      _ => return None,
    };
    if source.config_source_specifier.replace(specifier).is_some() {
      return None;
    }
  }
  Some(source)
}

#[cfg(test)]
mod tests {
  use super::core::config_source::ConfigSourceSpecifier as Specifier;
  use super::{core, duration, from_json, Value};

  fn read(json: &str) -> Option<core::ConfigSource> {
    from_json(json.as_bytes())
  }

  #[test]
  fn reads_a_file_ads_and_itself() {
    let source = read(
      r#"{"path_config_source": {"path": "/s.yaml", "watchedDirectory": {"path": "/d"}},
          "resourceApiVersion": "V3", "initial_fetch_timeout": "1.5s"}"#,
    )
    .unwrap();
    let Some(Specifier::PathConfigSource(path)) = &source.config_source_specifier else {
      panic!("{source:?}");
    };
    assert_eq!(path.path, "/s.yaml");
    assert_eq!(path.watched_directory.as_ref().unwrap().path, "/d");
    assert_eq!(source.resource_api_version, core::ApiVersion::V3 as i32);
    let timeout = source.initial_fetch_timeout.unwrap();
    assert_eq!((timeout.seconds, timeout.nanos), (1, 500_000_000));

    let source = read(r#"{"ads": {}, "resource_api_version": 2, "authorities": [{"name": "a"}]}"#);
    let source = source.unwrap();
    assert!(matches!(
      source.config_source_specifier,
      Some(Specifier::Ads(_))
    ));
    assert_eq!(source.resource_api_version, 2);
    assert_eq!(source.authorities[0].name, "a");

    let source = read(r#"{"self": {"transport_api_version": "V3"}, "ads": null}"#).unwrap();
    let Some(Specifier::Self_(this)) = &source.config_source_specifier else {
      panic!("{source:?}");
    };
    assert_eq!(this.transport_api_version, core::ApiVersion::V3 as i32);
    assert_eq!(read("{}"), Some(core::ConfigSource::default()));
  }

  #[test]
  fn reads_a_service_of_clusters() {
    let source = read(
      r#"{"apiConfigSource": {
            "apiType": "grpc", "transportApiVersion": "V3",
            "grpcServices": [{"envoyGrpc": {"clusterName": "sds", "authority": "a"},
                              "timeout": "2s",
                              "initialMetadata": [{"key": "k", "value": "v"}]}],
            "setNodeOnFirstMessageOnly": true,
            "rateLimitSettings": {"maxTokens": 7, "fillRate": 0.5},
            "request_timeout": "0.25s", "refresh_delay": "3s", "cluster_names": ["c"]}}"#,
    )
    .unwrap();
    let Some(Specifier::ApiConfigSource(api)) = &source.config_source_specifier else {
      panic!("{source:?}");
    };
    assert_eq!(api.api_type, core::api_config_source::ApiType::Grpc as i32);
    assert_eq!(api.transport_api_version, core::ApiVersion::V3 as i32);
    assert!(api.set_node_on_first_message_only);
    assert_eq!(api.cluster_names, ["c"]);
    assert_eq!(api.request_timeout.as_ref().unwrap().nanos, 250_000_000);
    assert_eq!(api.refresh_delay.as_ref().unwrap().seconds, 3);
    let limits = api.rate_limit_settings.as_ref().unwrap();
    assert_eq!(limits.max_tokens.as_ref().unwrap().value, 7);
    assert_eq!(limits.fill_rate.as_ref().unwrap().value, 0.5);
    let [service] = &api.grpc_services[..] else {
      panic!("{api:?}");
    };
    assert_eq!(service.timeout.as_ref().unwrap().seconds, 2);
    assert_eq!(service.initial_metadata[0].key, "k");
    assert_eq!(service.initial_metadata[0].value, "v");
    let Some(core::grpc_service::TargetSpecifier::EnvoyGrpc(envoy_grpc)) =
      &service.target_specifier
    else {
      panic!("{service:?}");
    };
    assert_eq!(envoy_grpc.cluster_name, "sds");
    assert_eq!(envoy_grpc.authority, "a");
  }

  #[test]
  fn what_it_does_not_read_is_no_config_source() {
    for json in [
      "",
      "{",
      "[]",
      "1",
      r#"{"unknown": 1}"#,
      r#"{"ads": {}, "self": {}}"#,
      r#"{"PathConfigSource": {"path": "/s.yaml"}}"#,
      r#"{"path_configSource": {"path": "/s.yaml"}}"#,
      // A field of the wrong type.
      r#"{"ads": 1}"#,
      r#"{"ads": {"x": 1}}"#,
      r#"{"path_config_source": {"path": 1}}"#,
      r#"{"resource_api_version": "V9"}"#,
      r#"{"resource_api_version": 1.5}"#,
      r#"{"initial_fetch_timeout": 1}"#,
      r#"{"initial_fetch_timeout": "1"}"#,
      r#"{"initial_fetch_timeout": "s"}"#,
      r#"{"initial_fetch_timeout": "1.s"}"#,
      r#"{"initial_fetch_timeout": "1.0000000001s"}"#,
      r#"{"authorities": {"name": "a"}}"#,
      // The deprecated path, and what is not read: a Google gRPC service, retries, validators.
      r#"{"path": "/s.yaml"}"#,
      r#"{"api_config_source": {"grpc_services": [{"google_grpc": {"target_uri": "a"}}]}}"#,
      r#"{"api_config_source": {"grpc_services": [{"retry_policy": {}}]}}"#,
      r#"{"api_config_source": {"config_validators": []}}"#,
      r#"{"api_config_source": {"api_type": "NONE"}}"#,
      r#"{"api_config_source": {"rate_limit_settings": {"max_tokens": -1}}}"#,
    ] {
      assert_eq!(read(json), None, "{json}");
    }
  }

  #[test]
  fn durations_have_a_sign_and_a_fraction() {
    let d = |text: &str| {
      let d = duration(&Value::String(text.to_string()))?;
      Some((d.seconds, d.nanos))
    };
    assert_eq!(d("0s"), Some((0, 0)));
    assert_eq!(d("15s"), Some((15, 0)));
    assert_eq!(d("0.001s"), Some((0, 1_000_000)));
    assert_eq!(d("1.000000001s"), Some((1, 1)));
    assert_eq!(d("-1.5s"), Some((-1, -500_000_000)));
    assert_eq!(d("1.5"), None);
    assert_eq!(d(".5s"), None);
    assert_eq!(d("1,5s"), None);
    assert_eq!(d("+1s"), None);
  }
}
