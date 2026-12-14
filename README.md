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

Early. It speaks HTTP/1.1, and HTTP/1.0 with `accept_http_10`, parsed with `httparse` and following
`http_protocol_options`, and HTTP/2 with the `h2` crate, following `http2_protocol_options`, when
`codec_type` is `HTTP2` or, under `AUTO`, the client opens with the HTTP/2 connection preface. It is the last filter of its filter chain
and sends requests upstream over connections it takes from, and returns to, the cluster's TCP
connection pool, through the network filter upstream ABI: over HTTP/1.1, or HTTP/2 with `h2` when the
cluster asks for HTTP/2 alone, an HTTP/2 connection keeping its session in the pool for the next request. It routes with an inline `route_config`, one from RDS, or
`scoped_routes` with the scopes listed inline, as Envoy's router does: virtual hosts with their match trees and virtual clusters, route matches including URI templates, redirects, direct responses, weighted clusters,
header changes with Envoy's substitution formats, host and path rewrites, the route and per-try timeouts with their headers, and
retries with their backoff, request body buffer and headers, hedged retries, internal redirects, request
mirroring, and upgrades such as WebSocket where `upgrade_configs` allow them, over HTTP/1.1 or as
HTTP/2 extended `CONNECT`s with `allow_connect`. It also normalizes paths, adjusts
request and response headers (`x-forwarded-for`, `x-request-id`, `via`, internal headers and so on),
finds the client's address with the XFF and custom header original IP detection extensions,
enforces the stream, request and connection timeouts, draining idle connections and those of
draining listeners or a server that fails its health check, sheds requests and keep-alive as the
overload manager asks, and answers gRPC
requests with trailers-only gRPC local replies, rewriting local replies as `local_reply_config`
says, and writes access logs, and the router's upstream logs of each try, to files, stdout or stderr
with response flags, byte counts and timings, as the HTTP connection manager and router do. It reads Envoy's runtime where the HTTP connection manager
and router do: runtime fractions, weighted cluster weights, retry keys, access log filters, path
settings and the reloadable features of the code it mirrors. Envoy serves runtime to dynamic modules
only on its main thread, so HCM v2 reads the keys there and refreshes them as workers use them.
Network filters have no timer ABI, so timers run on a thread of the module that wakes the filter through
its scheduler, on the filter's worker thread.
[KNOWN_DIFFERENCES.md](KNOWN_DIFFERENCES.md) lists where it behaves differently from Envoy's HTTP
connection manager.

## Performance

`testing/compat/tests/bench.rs` drives the same traffic through Envoy's HTTP connection manager (v1) and HCM v2 in one
Envoy with a single worker, over HTTP/1.1 and HTTP/2, and compares requests per second and Envoy's CPU per request:

```
HCM_PROFILE=release ENVOY_BIN=path/to/envoy cargo test --release -p hcm_v2_compat --test bench -- --ignored --nocapture
```

Build the module first with `cargo build --release -p hcm_v2`; the benchmark does not build it. Building it with `--features profile` and running with `HCM_PPROF=<file>[,<seconds>[,<thread>]]` writes where the Envoy worker spent its time, in Envoy and in the module. `BENCH_ONLY`,
`BENCH_SIDE`, `ENVOY_WORKERS`, `BENCH_SPLIT` (user and system CPU), `ENVOY_STRACE` and `ENVOY_STRACE_RAW` narrow or explain a run.

v2 handles 1.0x to 1.6x the requests per second of v1 in every shape but large request bodies: small requests, many
headers, large cookies, bodies and responses up to 64 KiB, new connections and many streams on one HTTP/2 connection.
Request bodies of 64 KiB or more are at 0.8x to 1.0x: the module copies the bytes in and out of Envoy where Envoy's own
codecs move buffers. Numbers vary by
about 10% between runs.

`cargo test --release -p hcm_v2 --lib -- --ignored --nocapture perf::` measures the cost of the connection manager
alone, with allocations per request. `PERF_PROFILE=1` prints a `pprof` profile and `PERF_TRACE=1` the places that
allocate.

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

HTTP filters implement HCM v2's filter API (`hcm/src/filter.rs`): the hooks of Envoy's HTTP filters,
called with the callbacks a filter uses on its stream. `hcm/src/filters` maps the type URL of a
filter's `typed_config` to its implementation. The router is HCM v2 itself. Of Envoy's own
filters, the buffer filter (`envoy.filters.http.buffer`), the CORS filter
(`envoy.filters.http.cors`), the CSRF filter (`envoy.filters.http.csrf`), the external authorization filter with an HTTP or Envoy gRPC
authorization service (`envoy.filters.http.ext_authz`), the external processing filter with an
Envoy gRPC processor, for headers, trailers, and buffered, partially buffered, streamed and full-duplex bodies (`envoy.filters.http.ext_proc`), the fault injection
filter (`envoy.filters.http.fault`), the gRPC-Web filter (`envoy.filters.http.grpc_web`), the header mutation filter (`envoy.filters.http.header_mutation`), the header to metadata filter
(`envoy.filters.http.header_to_metadata`), the health check filter
(`envoy.filters.http.health_check`), the JWT authentication filter
(`envoy.filters.http.jwt_authn`), the local rate limit filter
(`envoy.filters.http.local_ratelimit`), the rate limit filter with an Envoy gRPC rate limit service
(`envoy.filters.http.ratelimit`) and the RBAC filter (`envoy.filters.http.rbac`) are ported.

### Dynamic modules

The dynamic modules filter (`hcm/src/filters/dynamic_modules`), configured with Envoy's
`DynamicModuleFilter`, runs HTTP filters built as dynamic modules against the v2 ABI: Envoy's
dynamic-module HTTP filter ABI (`abi.h`) with every `envoy_dynamic_module_` symbol renamed to
`envoy_dynamic_module_v2_`. A module exports the `envoy_dynamic_module_v2_on_*` hooks and imports the
`envoy_dynamic_module_v2_callback_*` callbacks, which the filter defines on top of the filter API.
So far they cover headers, bodies, per-route configurations, buffer limits, dynamic and route
metadata, filter state, attributes, the stream's timing, custom flags, clearing the route cache, refreshing the route's cluster, the
upstream override host, the upstream hosts tried, the downstream peer, the route's cluster hosts, the worker index, local replies,
responses a filter streams itself, HTTP callouts and HTTP streams, metrics, stream resets, recreating the stream, go aways, draining the connection, continuing a stopped stream, the scheduler that
runs a filter again from another thread, the configuration's scheduler, load shed points, upstream socket options, and logging. Every
callback of Envoy's HTTP filter ABI is defined; those for tracing, secrets and requests from the configuration act as they do
when Envoy has none to give, and the process-wide ones, such as runtime and the function and shared data registries, go to
Envoy's own. Routes configure, enable and disable filters by name with `typed_per_filter_config`.

Modules are found the way Envoy finds dynamic modules: `lib<name>.so` in
`ENVOY_DYNAMIC_MODULES_SEARCH_PATH`, then the dynamic linker's search path.

The callbacks must be visible to the modules, so HCM v2 must either be linked into Envoy as a static
module, or be loaded with `load_globally: true`.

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
