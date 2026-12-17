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
`http_protocol_options`, and HTTP/2 with its own codec, following `http2_protocol_options`, when
`codec_type` is `HTTP2` or, under `AUTO`, the client opens with the HTTP/2 connection preface. It is the last filter of its filter chain
and sends requests upstream over connections it takes from, and returns to, the cluster's TCP
connection pool, through the network filter upstream ABI: over HTTP/1.1, or HTTP/2 when the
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
settings and the reloadable features of the code it mirrors that are off by default; it does not
have the older behavior that turning off one that is on by default brings back. Envoy serves runtime to dynamic modules
only on its main thread, so HCM v2 reads the keys there and refreshes them as workers use them.
A connection's timers use its network filter's Envoy timer, on its worker thread. HTTP filters have no
timer ABI, so the fault and ext_proc filters' timers run on a thread of the module that wakes the filter
through its scheduler, on the filter's worker thread.
HCM v2 supports none of the deprecated fields of Envoy's API: a configuration that sets one the
HTTP connection manager still acts on, such as a route's `rate_limits` or `max_grpc_timeout`, a
header matcher's `exact_match` or `append` of a header to add, is rejected with an error that names
the field.
[KNOWN_DIFFERENCES.md](KNOWN_DIFFERENCES.md) lists them, and where else it behaves differently
from Envoy's HTTP connection manager.

## Performance

`testing/compat/tests/bench.rs` puts the same load on Envoy's HTTP connection manager (v1) and HCM v2:
two listeners of one Envoy with a single worker thread, proxying to the same local backend over
HTTP/1.1 (HTTP/2 for gRPC). Each case keeps a fixed number of client connections busy; after a
warm-up, the sides take turns running for 3 seconds, and each keeps its best of 2 rounds. The tables
give v2's requests per second over v1's, from one run on an AMD EPYC 9R14. Ratios vary by up to
about 15% between runs, and more for a new connection per request.

```
cargo build --release --workspace
HCM_PROFILE=release ENVOY_BIN=path/to/envoy cargo test --release -p hcm_v2_compat --test bench -- --ignored --nocapture
```

| Request | HTTP/1.1, 16 connections | HTTP/2, 4 connections x 8 streams |
|---|---|---|
| GET, 2-byte response | 1.53x | 1.50x |
| 30 extra headers | 1.49x | 1.53x |
| 8 KB cookie | 1.59x | 1.49x |
| 4 KiB response | 1.48x | 1.50x |
| 64 KiB response | 1.33x | 1.30x |
| 1 MiB response | 1.10x | 1.09x |
| 1 KiB request body | 1.46x | 1.41x |
| 64 KiB request body | 1.28x | 1.35x |
| 1 MiB request body | 1.08x | 1.12x |

| Other loads | v2 / v1 |
|---|---|
| HTTP/1.1, 1 connection | 1.49x |
| HTTP/1.1, 64 connections | 1.57x |
| HTTP/1.1, a new connection per request | 1.31x |
| HTTP/2, 1 connection, 1 stream | 1.45x |
| HTTP/2, 1 connection, 100 streams | 1.42x |
| gRPC unary | 1.73x |
| gRPC client streaming, 10 messages | 1.70x |
| gRPC server streaming, 10 messages | 1.71x |
| gRPC bidirectional streaming, 10 messages each way | 1.72x |

`many_workers` runs Envoy in a cgroup of its own with a worker for each of its 8 CPUs, and the load in
another cgroup on 32 other CPUs, with 32 connections per worker (Envoy's exact connection balance).
v1 and v2 share the one Envoy, so they have the same workers and CPUs.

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

### Many routes

Routes match in their order, and Envoy's router tries the routes of a virtual host one after
another until one matches. HCM v2 indexes the routes of a virtual host that has 8 or more
(`hcm/src/router/index.rs`), as [envoyproxy/envoy#41191](https://github.com/envoyproxy/envoy/issues/41191)
asks for: each route is kept under one thing a request must have to match it, which is its exact
path, the text its prefix, regex or URI template starts with, or the value of a header or query
parameter it matches exactly, whichever fewest of the other routes share. A request is tried only
against the routes its own path, headers and query lead to, in the routes' order, so the route it
gets is the one that trying every route would give it, and no configuration is needed. With a
thousand routes a request costs what it costs with a few.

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
callback of Envoy's HTTP filter ABI is defined but the deprecated `callback_log`, which `callback_log_v2` replaces; those for tracing, secrets and requests from the configuration act as they do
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
CPUs, at most 48) run at once. A case that differs is run again once the others are done: it
fails if it differs then too, and is only named if it does not.

### Iterating

Building Envoy is the slow part, and a change to HCM v2 does not need it.

- The compat suite takes about a minute, against an Envoy binary that changes only when the
  fork's C++ does. `testing/compat/envoy-bin.sh` prints the path of one built from the fork's
  checkout (`~/envoy`, or `ENVOY_SRC`). It keeps the binary by the trees of the directories Envoy
  is built from, so it builds with Bazel only when one of them changed, and not when the fork
  only bumps HCM v2:

  ```sh
  ENVOY_BIN=$(testing/compat/envoy-bin.sh) cargo test -p hcm_v2_compat
  ```

- New behavior is tested here, in the unit tests and the compat suite, where a case is a few
  lines and is compared with the HTTP connection manager. The fork's
  `//test/extensions/dynamic_modules/hcm_v2:integration_test` shows that HCM v2 linked into Envoy
  statically works under Envoy's own test framework; it does not need a case for each behavior.
- The fork's test runs against a checkout of this repository, with nothing pushed and no pin
  bumped. This repository's `BUILD.bazel` is what Envoy's build uses of it:

  ```sh
  bazel test -c opt --override_repository=hcm_v2=$HOME/hcmv2 //test/extensions/dynamic_modules/hcm_v2:integration_test
  ```

  Once Envoy is built, the first such run takes a few minutes (2.5 on a 16-core Ryzen 9 9955HX)
  and a run after a change here half a minute. The pin in the fork's `MODULE.bazel` is bumped once
  for a batch of commits.
