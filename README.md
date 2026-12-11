# HCM v2

An HTTP/1.1 connection manager for [Envoy](https://github.com/envoyproxy/envoy), written in Rust as
a network-filter dynamic module. It does not use Envoy's HTTP connection manager, codecs or router:
it parses HTTP itself (with `httparse`), runs HTTP-filter modules, and sends requests upstream
through the `tcp_proxy` filter that follows it in the filter chain.

[KNOWN_DIFFERENCES.md](KNOWN_DIFFERENCES.md) lists where it behaves differently from Envoy's HTTP
connection manager.

## HTTP filters

HCM v2 runs HTTP-filter modules built against the v2 ABI: Envoy's dynamic-module HTTP filter ABI
(`abi.h`) with every `envoy_dynamic_module_` symbol renamed to `envoy_dynamic_module_v2_`. A filter
module exports the `envoy_dynamic_module_v2_on_*` hooks and imports the
`envoy_dynamic_module_v2_callback_*` callbacks, which HCM v2 defines (`hcm/src/host`).

Filter modules are found the way Envoy finds dynamic modules: `lib<name>.so` in
`ENVOY_DYNAMIC_MODULES_SEARCH_PATH`, then the dynamic linker's search path.

The callbacks must be visible to the filter modules, so HCM v2 must either be linked into Envoy as a
static module, or be loaded with `load_globally: true`:

```yaml
- name: hcm_v2
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.network.dynamic_modules.v3.DynamicModuleNetworkFilter
    dynamic_module_config: {name: hcm_v2, load_globally: true}
    filter_name: hcm_v2
    filter_config:
      "@type": type.googleapis.com/google.protobuf.StringValue
      value: |
        {"cluster": "backend",
         "http_filters": [{"dynamic_module_config": {"name": "my_filter"}, "filter_name": "f"}]}
- name: envoy.filters.network.tcp_proxy
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.network.tcp_proxy.v3.TcpProxy
    stat_prefix: hcm_v2
    cluster: backend
    max_early_data_bytes: 65536
```

## Building and testing

The workspace needs a nightly toolchain for `rustfmt`. HCM v2 depends on the Rust SDK of an Envoy
commit that has the `network_filter_set_delayed_close_timeout` callback; `-Zgit=shallow-deps`
avoids cloning Envoy's history.

```sh
cargo -Zgit=shallow-deps build --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
```

`testing/compat` runs Envoy with one listener on its HTTP connection manager and one on HCM v2,
sends the same bytes to both and compares what the client, the backend and the
`testing/filters/recorder` filter saw. It needs an Envoy binary with the same callback:

```sh
cargo build --workspace
ENVOY_BIN=/path/to/envoy-static cargo test -p hcm_v2_compat
```

`COMPAT_CASE=<name>` runs one case and `COMPAT_VERBOSE=1` prints what each side saw.
