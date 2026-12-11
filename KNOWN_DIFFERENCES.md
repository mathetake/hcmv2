# HCM v2: known differences from the HTTP connection manager

HCM v2 aims to behave like Envoy's HTTP connection manager (HCM) with the router filter, and
`testing/compat` checks that it does by sending the same bytes to both. These are the differences
that are known. "Phase" refers to the HCM v2 plan; "accepted" means no change is planned.

## Upstream

| Difference | Reason | Plan |
|---|---|---|
| One upstream connection per downstream connection, to the one cluster the route configuration names: no pool, routing or retries. | Requests go upstream through the `tcp_proxy` filter that follows HCM v2. | Phase 2 |
| The upstream closing closes the downstream connection; the HCM keeps it open and uses another upstream connection. | `tcp_proxy` closes the downstream connection with the upstream one. | Phase 2 |
| An upstream that cannot be reached gets no response; the router replies 503 `upstream connect error or disconnect/reset before headers`. An upstream that resets or sends a malformed response before its headers does get the router's 503. | `tcp_proxy` closes the downstream connection on connect failure. | Phase 2 |
| An upstream protocol error after a response, such as extra bytes, closes the downstream connection; the HCM closes only the upstream connection. | The upstream connection cannot be replaced. | Phase 2 |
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
| Of the route configuration only the clusters are used, and every route must name the same one. Virtual hosts and route matches are not evaluated, so no request gets a `404`. `rds` and `scoped_routes` are rejected. | See the upstream differences. | Phase 2 |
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
