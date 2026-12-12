# HCM v2: known differences from the HTTP connection manager

HCM v2 aims to behave like Envoy's HTTP connection manager (HCM) with the router filter, and
`testing/compat` checks that it does by sending the same bytes to both. These are the differences
that are known. "Phase" refers to the HCM v2 plan; "accepted" means no change is planned.

## Upstream

| Difference | Reason | Plan |
|---|---|---|
| Every request goes to the one cluster the route configuration names: no routing, retries, hedging or shadowing. | Not implemented. | Phase 2 |
| Upstream connections come from the cluster's TCP connection pool, not its HTTP/1 connection pool, so the HTTP pool's settings and stats, such as `max_requests_per_connection`, do not apply, and the circuit breakers are those of TCP connections. | HCM v2 does not use Envoy's HTTP pools. | Accepted |
| The route timeout is not enforced, though `x-envoy-expected-rq-timeout-ms: 15000` is sent as the router does by default. | Network filters have no timer ABI. | Phase 3 |
| `1xx` responses other than `101` are not forwarded. Upgrades and `CONNECT` are not supported. | Not implemented. | Phase 3 for `1xx`; upgrades are not planned yet |

## Headers and protocol

| Difference | Reason | Plan |
|---|---|---|
| Repeated values of headers the HCM keeps inline, such as `cache-control`, are not joined when added, so a filter sees one entry per value. | HCM v2 has its own header map. | Accepted |
| HTTP/1.0 always gets `426` and trailers are always dropped, as with the HCM's defaults; `accept_http_10` and `enable_trailers` cannot be turned on. | Not configurable yet. | Phase 3 |

## Configuration

| Difference | Reason | Plan |
|---|---|---|
| The `HttpConnectionManager` fields HCM v2 does not act on yet are ignored, and named in a warning when the configuration loads. It acts on `codec_type` (`AUTO` and `HTTP1` only), `route_config`, `http_filters`, `server_name`, `generate_request_id`, `max_request_headers_kb`, `common_http_protocol_options.max_headers_count` and `delayed_close_timeout`. | Not implemented. | Widened phase by phase |
| Of the route configuration only the clusters are used, and every route must name the same one. Virtual hosts and route matches are not evaluated, so no request gets a `404`. `rds` and `scoped_routes` are rejected. | Routing is not implemented. | Phase 2 |
| The only HTTP filters are the dynamic modules filter and the router, which must come last. An optional filter of another type is skipped, as the HCM skips unknown optional filters; any other is rejected. | Other filters are not ported to the filter API yet. | Ported one by one |
| A `google.protobuf.Struct` given as a dynamic module filter's `filter_config` reaches the module as JSON that HCM v2 serializes, so formatting and key order can differ from the HCM's. | HCM v2 serializes the JSON itself. | Accepted |
| No request, idle or stream timeouts. | Network filters have no timer ABI. | Phase 3 |
| No per-route filter configuration. | Not implemented. | Phase 4 |
| No access logs, stats, tracing, overload or drain handling. | Not implemented. | Not planned yet |

## Dynamic module HTTP filters

| Difference | Reason | Plan |
|---|---|---|
| Modules must be built against the v2 ABI (`envoy_dynamic_module_v2_*` symbols); a module built for Envoy's HTTP filter does not load. | HCM v2 defines the callbacks itself, without HTTP filter support in Envoy. | How SDKs build v2 modules is undecided |
| A module can read and change headers, send a local reply, continue a stream it stopped from one of its later hooks, and log. A module that imports any other callback fails to load. | Phase 1 defines only these callbacks. | Body access in Phase 3; the rest, including the scheduler for continuing from another thread, in Phase 4 |
