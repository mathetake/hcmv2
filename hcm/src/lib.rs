//! HCM v2: a replacement for Envoy's HTTP connection manager, written as a network-filter dynamic
//! module. HTTP filters implement the [`filter`] API; [`filters`] lists the ones it can run. For
//! now, requests go upstream through the `tcp_proxy` filter that follows it in the filter chain.

pub mod any;
pub mod codec;
pub mod config;
pub mod connection;
pub mod filter;
pub mod filter_chain;
pub mod filters;
pub mod headers;
pub mod stream;

use config::Config;
use connection::{Action, Connection, Settings, Shared, SystemEnvironment};
use envoy_proxy_dynamic_modules_rust_sdk::*;
use std::sync::Arc;
use std::time::Duration;

/// The filter state key the `tcp_proxy` filter reads its cluster from.
const TCP_PROXY_CLUSTER_KEY: &[u8] = b"envoy.tcp_proxy.cluster";

declare_network_filter_init_functions!(init, new_network_filter_config);

fn init() -> bool {
  true
}

fn new_network_filter_config<EC: EnvoyNetworkFilterConfig, ENF: EnvoyNetworkFilter>(
  _envoy_config: &mut EC,
  _name: &str,
  config: &[u8],
) -> Option<Box<dyn NetworkFilterConfig<ENF>>> {
  match HcmConfig::new(config) {
    Ok(c) => Some(Box::new(c)),
    Err(e) => {
      envoy_log_error!("{}", e);
      None
    },
  }
}

struct HcmConfig {
  shared: Arc<Shared>,
  cluster: String,
  delayed_close_timeout: Duration,
}

impl HcmConfig {
  fn new(bytes: &[u8]) -> Result<Self, String> {
    let config = Config::parse(bytes)?;
    if !config.unsupported.is_empty() {
      envoy_log_warn!(
        "hcm_v2 ignores these HttpConnectionManager fields, which it does not support yet: {}",
        config.unsupported.join(", ")
      );
    }
    let mut filters = Vec::new();
    for f in &config.http_filters {
      match filters::new_factory(f)? {
        Some(factory) => filters.push(factory),
        None => envoy_log_warn!(
          "hcm_v2 skips optional HTTP filter '{}' of unknown type '{}'",
          f.name,
          f.type_url
        ),
      }
    }
    Ok(Self {
      shared: Arc::new(Shared {
        settings: Settings {
          server_name: config.server_name,
          generate_request_id: config.generate_request_id,
          max_request_headers_count: config.max_request_headers_count as usize,
          max_request_headers_bytes: config.max_request_headers_kb as usize * 1024,
        },
        filters,
        env: Box::new(SystemEnvironment),
      }),
      cluster: config.cluster,
      delayed_close_timeout: config.delayed_close_timeout,
    })
  }
}

impl<ENF: EnvoyNetworkFilter> NetworkFilterConfig<ENF> for HcmConfig {
  fn new_network_filter(&self, _envoy: &mut ENF) -> Box<dyn NetworkFilter<ENF>> {
    Box::new(HcmFilter {
      connection: Connection::new(self.shared.clone()),
      cluster: self.cluster.clone(),
      delayed_close_timeout: self.delayed_close_timeout,
    })
  }
}

struct HcmFilter {
  connection: Connection,
  cluster: String,
  delayed_close_timeout: Duration,
}

type DataStatus = abi::envoy_dynamic_module_type_on_network_filter_data_status;

impl<ENF: EnvoyNetworkFilter> NetworkFilter<ENF> for HcmFilter {
  fn on_new_connection(&mut self, envoy: &mut ENF) -> DataStatus {
    envoy.set_delayed_close_timeout(self.delayed_close_timeout);
    if !envoy.set_filter_state_typed(TCP_PROXY_CLUSTER_KEY, self.cluster.as_bytes()) {
      envoy_log_error!(
        "hcm_v2: failed to set the upstream cluster '{}'",
        self.cluster
      );
    }
    // The filters that follow see the connection when the first request is sent upstream.
    DataStatus::StopIteration
  }

  fn on_read(&mut self, envoy: &mut ENF, _: usize, end_stream: bool) -> DataStatus {
    let data = flatten(envoy.get_read_buffer_chunks().0);
    envoy.drain_read_buffer(data.len());
    let actions = self.connection.on_downstream_data(&data, end_stream);
    apply(envoy, actions);
    DataStatus::StopIteration
  }

  fn on_write(&mut self, envoy: &mut ENF, _: usize, end_stream: bool) -> DataStatus {
    let data = flatten(envoy.get_write_buffer_chunks().0);
    envoy.drain_write_buffer(data.len());
    let actions = self.connection.on_upstream_data(&data, end_stream);
    apply(envoy, actions);
    DataStatus::StopIteration
  }

  fn on_event(
    &mut self,
    _: &mut ENF,
    event: abi::envoy_dynamic_module_type_network_connection_event,
  ) {
    use abi::envoy_dynamic_module_type_network_connection_event::*;
    if matches!(event, RemoteClose | LocalClose) {
      self.connection.on_close();
    }
  }

  fn on_destroy(&mut self, _: &mut ENF) {
    self.connection.on_close();
  }
}

fn flatten(chunks: Vec<EnvoyBuffer>) -> Vec<u8> {
  let mut data = Vec::with_capacity(chunks.iter().map(|c| c.as_slice().len()).sum());
  for c in &chunks {
    data.extend_from_slice(c.as_slice());
  }
  data
}

fn apply<ENF: EnvoyNetworkFilter>(envoy: &mut ENF, actions: Vec<Action>) {
  for action in actions {
    match action {
      Action::Upstream(bytes) => envoy.inject_read_data(&bytes, false),
      Action::Downstream(bytes) => envoy.inject_write_data(&bytes, false),
      Action::Close { delayed } => {
        use abi::envoy_dynamic_module_type_network_connection_close_type::*;
        envoy.close(
          if delayed {
            FlushWriteAndDelay
          } else {
            FlushWrite
          },
        )
      },
    }
  }
}

/// Builds a default `T` changed by `f`, for the generated protos, which are non-exhaustive.
#[cfg(test)]
pub(crate) fn with<T: Default>(f: impl FnOnce(&mut T)) -> T {
  let mut t = T::default();
  f(&mut t);
  t
}

#[cfg(test)]
mod tests {
  use super::*;
  use envoy_types::pb::envoy::config::route::v3::{
    route::Action,
    route_action::ClusterSpecifier,
    Route,
    RouteAction,
    RouteConfiguration,
    VirtualHost,
  };
  use envoy_types::pb::envoy::extensions::filters::network::http_connection_manager::v3::{
    http_connection_manager::RouteSpecifier,
    http_filter::ConfigType,
    HttpConnectionManager,
    HttpFilter,
  };
  use envoy_types::pb::google::protobuf::Any;
  use prost::Message;

  fn hcm(filters: Vec<HttpFilter>) -> Vec<u8> {
    let route = with(|r: &mut Route| {
      r.action = Some(Action::Route(with(|a: &mut RouteAction| {
        a.cluster_specifier = Some(ClusterSpecifier::Cluster("backend".to_string()));
      })));
    });
    let rc = with(|rc: &mut RouteConfiguration| {
      rc.virtual_hosts = vec![with(|vh: &mut VirtualHost| vh.routes = vec![route])];
    });
    with(|h: &mut HttpConnectionManager| {
      h.route_specifier = Some(RouteSpecifier::RouteConfig(rc));
      h.http_filters = filters;
      h.via = "unsupported".to_string();
    })
    .encode_to_vec()
  }

  fn filter(type_url: &str, is_optional: bool) -> HttpFilter {
    with(|f: &mut HttpFilter| {
      f.name = "f".to_string();
      f.config_type = Some(ConfigType::TypedConfig(with(|a: &mut Any| {
        a.type_url = type_url.to_string();
      })));
      f.is_optional = is_optional;
    })
  }

  #[test]
  fn config_without_filters() {
    let c = HcmConfig::new(&hcm(vec![])).unwrap();
    assert_eq!(c.cluster, "backend");
    assert!(c.shared.filters.is_empty());
    assert_eq!(c.shared.settings.max_request_headers_bytes, 60 * 1024);
    assert_eq!(c.delayed_close_timeout, Duration::from_secs(1));
  }

  #[test]
  fn optional_filters_of_unknown_types_are_skipped() {
    let c = HcmConfig::new(&hcm(vec![
      filter("type.googleapis.com/x.Y", true),
      filter(config::ROUTER_TYPE_URL, false),
    ]))
    .unwrap();
    assert!(c.shared.filters.is_empty());
  }

  #[test]
  fn config_errors() {
    assert!(HcmConfig::new(b"\xff").is_err());
    let e = HcmConfig::new(&hcm(vec![
      filter("type.googleapis.com/x.Y", false),
      filter(config::ROUTER_TYPE_URL, false),
    ]))
    .err()
    .unwrap();
    assert!(e.contains("no implementation for type URL"), "{e}");
  }
}
