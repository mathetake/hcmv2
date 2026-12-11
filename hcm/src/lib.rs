//! HCM v2: an HTTP connection manager that runs as a network-filter dynamic module and hosts
//! HTTP-filter modules built against the v2 ABI (see `host`). Requests go upstream through the
//! `tcp_proxy` filter that follows it in the filter chain.

pub mod codec;
pub mod config;
pub mod connection;
pub mod filter_chain;
pub mod headers;
pub mod host;
pub mod stream;

use config::Config;
use connection::{Action, Connection, FilterFactory, Settings, Shared, SystemEnvironment};
use envoy_proxy_dynamic_modules_rust_sdk::*;
use filter_chain::StreamFilter;
use host::hosted_filter::{FilterSettings, HostedFilterFactory};
use host::loader::host_abi_version;
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;
use stream::StreamState;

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

struct HostedFactory(Arc<HostedFilterFactory>);

impl FilterFactory for HostedFactory {
  fn create(&self, state: &Rc<RefCell<StreamState>>, index: usize) -> Box<dyn StreamFilter> {
    Box::new(self.0.new_filter(state, index))
  }
}

struct HcmConfig {
  shared: Arc<Shared>,
  cluster: Option<String>,
  delayed_close_timeout: Duration,
}

impl HcmConfig {
  fn new(bytes: &[u8]) -> Result<Self, String> {
    let config = Config::parse(bytes)?;
    let mut filters: Vec<Box<dyn FilterFactory>> = Vec::new();
    if !config.http_filters.is_empty() {
      host::check_callbacks_visible()?;
      for f in &config.http_filters {
        let filter_config = f.filter_config_bytes();
        let settings = FilterSettings {
          module_name: &f.dynamic_module_config.name,
          do_not_close: f.dynamic_module_config.do_not_close,
          load_globally: f.dynamic_module_config.load_globally,
          filter_name: &f.filter_name,
          filter_config: &filter_config,
        };
        let factory = HostedFilterFactory::new(&settings)?;
        let module = factory.module();
        if module.abi_version() != host_abi_version() {
          envoy_log_warn!(
            "HTTP filter module '{}' is built against ABI {} but HCM v2 against {}",
            module.name(),
            module.abi_version(),
            host_abi_version()
          );
        }
        filters.push(Box::new(HostedFactory(Arc::new(factory))));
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
      delayed_close_timeout: Duration::from_millis(config.delayed_close_timeout_ms),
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
  cluster: Option<String>,
  delayed_close_timeout: Duration,
}

type DataStatus = abi::envoy_dynamic_module_type_on_network_filter_data_status;

impl<ENF: EnvoyNetworkFilter> NetworkFilter<ENF> for HcmFilter {
  fn on_new_connection(&mut self, envoy: &mut ENF) -> DataStatus {
    envoy.set_delayed_close_timeout(self.delayed_close_timeout);
    if let Some(cluster) = &self.cluster {
      if !envoy.set_filter_state_typed(TCP_PROXY_CLUSTER_KEY, cluster.as_bytes()) {
        envoy_log_error!("hcm_v2: failed to set the upstream cluster '{}'", cluster);
      }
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

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn config_without_filters() {
    let c = HcmConfig::new(br#"{"cluster": "backend"}"#).unwrap();
    assert_eq!(c.cluster.as_deref(), Some("backend"));
    assert!(c.shared.filters.is_empty());
    assert_eq!(c.shared.settings.max_request_headers_bytes, 60 * 1024);
    assert_eq!(c.delayed_close_timeout, Duration::from_secs(1));
  }

  #[test]
  fn config_errors() {
    assert!(HcmConfig::new(b"{").is_err());
    // A unit test binary does not export HCM v2's callbacks, as an HCM v2 loaded without
    // load_globally would not.
    let with_filter = br#"{"http_filters": [{"dynamic_module_config": {"name": "x"},
      "filter_name": "f"}]}"#;
    let e = HcmConfig::new(with_filter).err().unwrap();
    assert!(e.contains("load_globally: true"), "{e}");
  }
}
