# HCM v2

A replacement for Envoy's HTTP connection manager, written in Rust as a terminal network-filter
dynamic module. It does not use Envoy's HTTP connection manager, codecs, router or HTTP connection
pools: it parses and encodes HTTP itself, runs HTTP-filter modules and manages its own upstream
connections. It isn't tied to one HTTP version.

## Envoy changes

This currently depends on Envoy core changes that are not upstream. They live on the `hcm-v2`
branch of the fork, [mathetake/envoy#2](https://github.com/mathetake/envoy/pull/2). Build Envoy
from that branch to run the module.

## Status

Early. What works:

- **Downstream**: HTTP/1.1, HTTP/1.0 with `accept_http_10`, and HTTP/2, each with its own codec.
- **Upstream**: HTTP/1.1 or HTTP/2, over connections of the cluster's TCP connection pool.
- **Routing**: an inline `route_config`, RDS or `scoped_routes`, with what Envoy's router does
  with a route: matching, redirects, direct responses, weighted clusters, header changes,
  rewrites, timeouts, retries and hedging, internal redirects, mirroring and upgrades.
- **The connection manager's own work**: path normalization, the headers it adds and removes,
  original IP detection, timeouts, draining, overload actions, local replies, access logs,
  tracing and runtime.
- **HTTP filters**: the router, ports of [Envoy's filters](#http-filters) and dynamic modules.

It supports none of the deprecated fields of Envoy's API: a configuration that sets one is
rejected with an error that names the field. [KNOWN_DIFFERENCES.md](KNOWN_DIFFERENCES.md) lists
where it behaves differently from Envoy's HTTP connection manager.

## Performance

`testing/compat/tests/bench.rs` puts the same load on Envoy's HTTP connection manager (v1) and HCM v2:
two listeners of one Envoy with a single worker thread, each with only the router filter, proxying
to the same local backend over HTTP/1.1 (HTTP/2 for gRPC). Each case keeps a fixed number of client
connections busy; after a warm-up, the sides take turns running for 3 seconds, and each keeps its
best of 2 rounds. The tables give v2's requests per second over v1's, from one run on the
performance cores of an Intel i9-14900HX. Ratios vary by up to about 10% between runs.

```
cargo build --release --workspace
HCM_PROFILE=release ENVOY_BIN=path/to/envoy cargo test --release -p hcm_v2_compat --test bench -- --ignored --nocapture
```

| Request | HTTP/1.1, 16 connections | HTTP/2, 4 connections x 8 streams |
|---|---|---|
| GET, 2-byte response | 1.26x | 1.38x |
| 30 extra headers | 1.57x | 1.63x |
| 8 KB cookie | 1.91x | 1.64x |
| 4 KiB response | 1.26x | 1.37x |
| 64 KiB response | 1.17x | 1.23x |
| 1 MiB response | 0.99x | 1.07x |
| 1 KiB request body | 1.27x | 1.41x |
| 64 KiB request body | 1.20x | 1.26x |
| 1 MiB request body | 1.02x | 1.17x |

| Other loads | v2 / v1 |
|---|---|
| HTTP/1.1, 1 connection | 1.19x |
| HTTP/1.1, 64 connections | 1.29x |
| HTTP/1.1, a new connection per request | 1.17x |
| HTTP/2, 1 connection, 1 stream | 1.32x |
| HTTP/2, 1 connection, 100 streams | 1.35x |
| gRPC unary | 1.70x |
| gRPC client streaming, 10 messages | 1.78x |
| gRPC server streaming, 10 messages | 2.18x |
| gRPC bidirectional streaming, 10 messages each way | 1.97x |

`odd_configs` sends the GET through larger configurations.

| Configuration | HTTP/1.1, 16 connections | HTTP/2, 4 connections x 8 streams |
|---|---|---|
| 1000 prefix routes | 1.78x | 2.03x |
| 1000 exact path routes | 1.80x | 2.10x |
| 200 regex routes | 1.63x | 1.87x |
| 200 URI template routes | 1.80x | 2.11x |
| 100 routes of 20 header matchers | 4.42x | 5.32x |
| 100 routes of 10 query parameter matchers | 4.05x | 4.70x |
| 100 routes of a cookie matcher | 1.34x | 1.45x |
| 10000 virtual hosts | 1.25x | 1.40x |
| 2000 wildcard domains | 1.26x | 1.36x |
| 1000 route scopes | 1.22x | 1.32x |
| Matcher tree of 10000 paths | 1.30x | 1.47x |
| Matcher list of 200 header predicates | 1.50x | 1.69x |
| 20 headers added at each of 3 levels | 1.60x | 1.58x |
| 100 headers to remove | 1.46x | 1.42x |
| 100 weighted clusters | 1.24x | 1.36x |
| 200 virtual clusters | 1.63x | 1.75x |
| 20 hash policies | 1.48x | 1.53x |
| Retry policy with long lists | 1.22x | 1.31x |
| Route with every per-route feature | 1.21x | 1.28x |
| Mirrored request | 1.45x | 1.46x |
| Direct response | 1.33x | 1.61x |
| 100 local reply mappers | 1.32x | 1.57x |
| 50 early header mutations | 1.60x | 1.60x |
| 100 trusted `x-forwarded-for` ranges | 2.03x | 2.27x |
| 500 RBAC policies | 4.66x | 5.46x |
| 200 JWT rules | 1.38x | 1.55x |
| 200 CORS origins | 1.27x | 1.35x |
| 20 header mutation filters | 1.22x | 1.33x |
| Local rate limit of 100 descriptors | 1.22x | 1.36x |
| 8 kB of JSON compressed with gzip | 1.04x | 1.07x |
| 8 kB of JSON compressed with Brotli | 1.13x | 1.13x |
| 8 kB of JSON compressed with Zstandard | 1.38x | 1.37x |
| 2.5 kB path to normalize | 1.53x | 1.48x |
| 90 request headers | 2.04x | 1.88x |

`idle_connections` gives Envoy's allocated memory for each of 2000 idle keep-alive connections,
after a GET on each.

| Idle connection | v1 | v2 |
|---|---|---|
| HTTP/1.1 | 15.9 KB | 13.1 KB |
| HTTP/2 | 35.2 KB | 20.5 KB |

`inflight_requests` gives it for each of 1000 requests awaiting their responses, with HTTP/1.1
clients of one request each and HTTP/2 clients of 100 streams each.

| Request awaiting its response | v1 | v2 |
|---|---|---|
| HTTP/1.1 | 39.9 KB | 26.3 KB |
| HTTP/2 | 27.1 KB | 15.8 KB |

`many_workers` runs Envoy in a cgroup of its own with a worker for each of its 8 CPUs, and the load in
another cgroup on 32 other CPUs, with 32 connections per worker (Envoy's exact connection balance).
v1 and v2 share the one Envoy, so they have the same workers and CPUs. This table is from one run
on an AMD EPYC 9R14 with the compat suite's filter chain.

```
./testing/compat/bench-cgroup.sh 8-15 16-47 env HCM_PROFILE=release ENVOY_BIN=path/to/envoy cargo test --release -p hcm_v2_compat --test bench many_workers -- --ignored --nocapture
```

| Request, 8 workers | HTTP/1.1, 256 connections | HTTP/2, 32 connections x 8 streams |
|---|---|---|
| GET, 2-byte response | 1.48x | 1.44x |
| 4 KiB response | 1.45x | 1.42x |
| 64 KiB response | 1.29x | 1.27x |
| 64 KiB request body | 1.34x | 1.32x |
| A new connection per request | 1.29x | - |
| gRPC unary | - | 1.62x |

## Configuration

The configuration is Envoy's `HttpConnectionManager`, unchanged: move the HTTP connection manager's
`typed_config` into the dynamic module network filter's `filter_config`. Envoy passes it to HCM v2
serialized, and HCM v2 aims to treat every field as Envoy's HTTP connection manager does. Fields it
does not act on yet are named in a warning when the configuration loads.

```yaml
- name: hcm_v2
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.network.dynamic_modules.v3.DynamicModuleNetworkFilter
    dynamic_module_config: {name: hcm_v2, load_globally: true}
    filter_name: hcm_v2
    terminal_filter: true
    filter_config:
      "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
      stat_prefix: ingress
      route_config:
        virtual_hosts:
        - name: all
          domains: ["*"]
          routes:
          - match: {prefix: "/"}
            route: {cluster: backend}
      http_filters:
      - name: my_filter
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.http.dynamic_modules.v3.DynamicModuleFilter
          dynamic_module_config: {name: my_filter}
          filter_name: f
      - name: envoy.filters.http.router
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
```

## HTTP filters

HTTP filters implement HCM v2's own filter API (`hcm/src/filter.rs`), which has the hooks of
Envoy's HTTP filters. They are configured as in Envoy: `http_filters` names a filter by the type
URL of its `typed_config`, and routes configure, enable and disable filters by name with
`typed_per_filter_config`. The router is HCM v2 itself.

These filters of Envoy are ported (`hcm/src/filters`):

| Filter | Name | Supports |
|---|---|---|
| Adaptive concurrency | `envoy.filters.http.adaptive_concurrency` | |
| Admission control | `envoy.filters.http.admission_control` | |
| Alternate protocols cache | `envoy.filters.http.alternate_protocols_cache` | Stores nothing: no upstream is HTTP/3 |
| API key auth | `envoy.filters.http.api_key_auth` | |
| AWS request signing | `envoy.filters.http.aws_request_signing` | SigV4; credentials inline, from the environment or a credentials file |
| Bandwidth limit | `envoy.filters.http.bandwidth_limit` | |
| Basic auth | `envoy.filters.http.basic_auth` | |
| Buffer | `envoy.filters.http.buffer` | |
| Composite | `envoy.filters.http.composite` | not `dynamic_config` |
| Compressor | `envoy.filters.http.compressor` | gzip, Brotli and Zstandard |
| CORS | `envoy.filters.http.cors` | |
| Credential injector | `envoy.filters.http.credential_injector` | A generic secret, static or over SDS |
| CSRF | `envoy.filters.http.csrf` | |
| Custom response | `envoy.filters.http.custom_response` | The local response and redirect policies |
| Decompressor | `envoy.filters.http.decompressor` | gzip, Brotli and Zstandard |
| External authorization | `envoy.filters.http.ext_authz` | An HTTP or Envoy gRPC service |
| External processing | `envoy.filters.http.ext_proc` | An Envoy gRPC processor, every body mode |
| Fault injection | `envoy.filters.http.fault` | |
| gRPC HTTP/1.1 bridge | `envoy.filters.http.grpc_http1_bridge` | |
| gRPC stats | `envoy.filters.http.grpc_stats` | |
| gRPC-JSON transcoder | `envoy.filters.http.grpc_json_transcoder` | |
| gRPC-Web | `envoy.filters.http.grpc_web` | |
| Geoip | `envoy.filters.http.geoip` | The MaxMind provider; files are read once |
| Header mutation | `envoy.filters.http.header_mutation` | |
| Header to metadata | `envoy.filters.http.header_to_metadata` | |
| Health check | `envoy.filters.http.health_check` | |
| IP tagging | `envoy.filters.http.ip_tagging` | Tags inline or in a JSON file, read once |
| JWT authentication | `envoy.filters.http.jwt_authn` | |
| Kill request | `envoy.filters.http.kill_request` | |
| Local rate limit | `envoy.filters.http.local_ratelimit` | |
| Lua | `envoy.filters.http.lua` | LuaJIT; not `stats` |
| Matcher wrapper | `envoy.filters.http.match_delegate` | |
| OAuth2 | `envoy.filters.http.oauth2` | AES-256-GCM cookies only; not `ES512` |
| Rate limit | `envoy.filters.http.ratelimit` | An Envoy gRPC rate limit service |
| Rate limit quota | `envoy.filters.http.rate_limit_quota` | |
| RBAC | `envoy.filters.http.rbac` | |
| Set metadata | `envoy.filters.http.set_metadata` | |
| Stateful session | `envoy.filters.http.stateful_session` | Cookie, header and envelope session states |

### Dynamic modules

Envoy's `DynamicModuleFilter` runs HTTP filters built as dynamic modules against the **v2 ABI**:
Envoy's dynamic-module HTTP filter ABI (`abi.h`) with every `envoy_dynamic_module_` symbol renamed
to `envoy_dynamic_module_v2_`. HCM v2 loads the modules itself and defines the callbacks they
import (`hcm/src/filters/dynamic_modules`).

- Every callback of Envoy's HTTP filter ABI is defined, except the deprecated `callback_log`,
  which `callback_log_v2` replaces.
- `envoy.formatter.dynamic_modules` and `envoy.matching.matchers.dynamic_modules` use the
  formatter and matcher hooks and callbacks of the same ABI.
  [KNOWN_DIFFERENCES.md](KNOWN_DIFFERENCES.md#dynamic-module-http-filters) has what differs.
- Modules are found the way Envoy finds them: `lib<name>.so` in
  `ENVOY_DYNAMIC_MODULES_SEARCH_PATH`, then the dynamic linker's search path.
- The callbacks must be visible to the modules, so HCM v2 must be linked into Envoy as a static
  module or loaded with `load_globally: true`.

## Building and testing

The workspace needs a nightly toolchain for `rustfmt`. HCM v2 depends on the Rust SDK of an Envoy
commit that has the `network_filter_set_delayed_close_timeout` callback and the network filter
upstream ABI; `-Zgit=shallow-deps` avoids cloning Envoy's history.

```sh
cargo -Zgit=shallow-deps build --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
```

`testing/compat` runs Envoy with one listener on its HTTP connection manager and one on HCM v2,
sends the same bytes to both and compares what the client, the backend and the
`testing/filters/recorder` filter saw. It needs an Envoy binary with the same ABI:

```sh
cargo build --workspace
ENVOY_BIN=/path/to/envoy-static cargo test -p hcm_v2_compat
```

`COMPAT_CASE=<name>` runs one case and `COMPAT_VERBOSE=1` prints what each side saw. Runs of
`COMPAT_CHUNK` cases (4) each get an Envoy of their own, and `COMPAT_JOBS` of them (half the
CPUs, at most 48) run at once.

`hcm/fuzz` has cargo-fuzz targets for the codecs, the gRPC-JSON transcoder, whole connections and
configurations:

```sh
cd hcm && cargo +nightly fuzz run -O http2_server
```
