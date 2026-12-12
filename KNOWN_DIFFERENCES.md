# HCM v2: known differences from the HTTP connection manager

HCM v2 aims to behave like Envoy's HTTP connection manager (HCM) with the router filter, and
`testing/compat` checks that it does by sending the same bytes to both. These are the differences
that are known. "Phase" refers to the HCM v2 plan; "accepted" means no change is planned.

## Upstream

| Difference | Reason | Plan |
|---|---|---|
| Retries follow the retry policy and the retry headers, but hedged retries are not sent: with `hedge_on_per_try_timeout`, a per-try timeout leaves the try running and starts no other. A retry policy's `retry_host_predicate`, `retry_priority`, `retry_options_predicates`, `host_selection_retry_max_attempts`, `rate_limited_retry_back_off` and `refresh_cluster_on_retry` are ignored and named in a warning. | Not implemented. | Phase 2 |
| The cluster's `max_retries` circuit breaker and retry budget do not limit retries, and the `upstream.use_retry` and `upstream.base_retry_backoff_ms` runtime keys are not read: every retry the policy allows is sent, after the default 25 ms base backoff unless `retry_back_off` sets one. | Network filters cannot read a cluster's resource manager or runtime. | Accepted until the ABI exposes them |
| Mirror requests (`request_mirror_policies`) end when the downstream connection closes, where the HCM's run on in the cluster's async client, and get the listener's local address appended to `x-forwarded-for`, where the HCM appends the node's. Upgrade requests are not mirrored, the cluster's own mirror policies (`HttpProtocolOptions.request_mirror_policies`) are not read, `remove_on_match` header mutations are rejected, and `stat_prefix` and `trace_sampled` are ignored and named in a warning. | A module's upstream connections belong to its downstream connection, and it cannot learn the node's address or a cluster's options. HCM v2 has no stats or tracing. | Accepted until the ABI exposes them; upgrades in Phase 3 |
| The retry buffer limit is the route's or virtual host's `request_body_buffer_limit` or `per_request_buffer_limit_bytes`, or else 1 MiB, the default `per_connection_buffer_limit_bytes`; the listener's own setting is not read. | A module cannot learn the listener's buffer limit. | Accepted |
| Upstream connections come from the cluster's TCP connection pool, not its HTTP/1 connection pool, so the HTTP pool's settings and stats, such as `max_requests_per_connection`, do not apply, and the circuit breakers are those of TCP connections. Load balancing ignores `hash_policy` and `metadata_match`. | HCM v2 does not use Envoy's HTTP pools. | Accepted for the pools; hashing in Phase 2 |
| The cluster's `max_stream_duration` (`HttpProtocolOptions.common_http_protocol_options`) is not enforced; `x-envoy-upstream-stream-duration-ms` is. | A module cannot learn a cluster's options. | Accepted until the ABI exposes them |
| `1xx` responses other than `101` are not forwarded. `CONNECT` is not supported: `upgrade_configs` entries and route `upgrade_configs` for it are ignored and named in a warning, and an upgrade config's own `filters` are rejected. | Not implemented. | Phase 3 for `1xx`; `CONNECT` is not planned yet |

## Headers and protocol

| Difference | Reason | Plan |
|---|---|---|
| Repeated values of the headers Envoy keeps inline, such as `cache-control`, are joined as Envoy joins them, using the list of inline headers of a full Envoy build. Headers made inline with the bootstrap's `inline_headers` are not joined. | A module cannot learn the bootstrap's inline headers. | Accepted |
| With `use_remote_address`, a request from a loopback address gets the listener's local address appended to `x-forwarded-for`, where the HCM appends the node's address. | A module cannot learn the node's address. | Accepted until the ABI exposes it |
| HTTP/1.0 always gets `426`, trailers are always dropped, `Expect: 100-continue` is always answered by HCM v2, custom methods are rejected and absolute URLs are accepted, as with the HCM's defaults; `accept_http_10`, `enable_trailers`, `proxy_100_continue`, `allow_custom_methods` and `allow_absolute_url` cannot be changed. | Not configurable yet. | Phase 3 |
| Upgrades follow the runtime defaults: the body of any upgrade request waits for a `101` (`envoy.reloadable_features.http_pause_generic_upgrade_request_body`), a WebSocket request without a `sec-websocket-key` gets one whose `101` must answer it (`envoy.reloadable_features.http1_synthesize_websocket_key`), and a failed WebSocket handshake keeps its upgrade headers (`envoy.reloadable_features.strip_upgrade_header_on_failed_websocket_upgrades`). | Network filters cannot read runtime. | Accepted until the ABI exposes runtime |
| Path normalization follows the runtime defaults: a path with a fragment is always rejected (`envoy.reloadable_features.http_reject_path_with_fragment`), and an unset `normalize_path` is always off (`http_connection_manager.normalize_path`). | Network filters cannot read runtime. | Accepted until the ABI exposes runtime |

## Configuration

| Difference | Reason | Plan |
|---|---|---|
| The `HttpConnectionManager` and router fields HCM v2 does not act on yet are ignored, and named in a warning when the configuration loads. | Not implemented. | Widened phase by phase |
| Route configuration fields HCM v2 does not act on, such as `cors`, `rate_limits` and `hedge_policy`, are ignored and named in a warning. Settings it cannot ignore without routing differently are rejected: `rds`, `scoped_routes`, `vhds`, cluster specifier plugins, virtual host `matcher` inputs other than request headers and custom matchers in it, `connect_matcher`, `tls_context.validated`, `dynamic_metadata` and `filter_state` matches, path match and rewrite policies other than URI templates, and `auto_host_rewrite`. | Not implemented. | Phase 2 |
| Runtime overrides of `runtime_fraction` and weighted cluster weights are not read; the defaults apply. | Network filters cannot read runtime. | Accepted until the ABI exposes runtime |
| `validate_clusters` is not checked, so a route to a cluster that does not exist loads and gets the route's `cluster_not_found_response_code` at request time. Such a request fails `strict_check_headers` first, where the router would report the missing cluster. | The ABI cannot list clusters at configuration time, and HCM v2 learns that a cluster is missing only when it asks for a connection. | Accepted |
| The only HTTP filters are the dynamic modules filter and the router, which must come last. An optional filter of another type is skipped, as the HCM skips unknown optional filters; any other is rejected. | Other filters are not ported to the filter API yet. | Ported one by one |
| A `google.protobuf.Struct` given as a dynamic module filter's `filter_config` reaches the module as JSON that HCM v2 serializes, so formatting and key order can differ from the HCM's. | HCM v2 serializes the JSON itself. | Accepted |
| `local_reply_config` mappers cannot use `response_flag_filter`, `metadata_filter` or `extension_filter`, and formats (here and in `direct_response.body_format`) cannot use formatter extensions; such configurations are rejected. Runtime keys of mapper filters are not read: comparisons use their `default_value` and `runtime_filter` its `percent_sampled`. `not_health_check_filter` always matches and `traceable_filter` never does. | HCM v2 does not track response flags or dynamic metadata, and has no health checks or tracing. Network filters cannot read runtime. | Widened as needed |
| Header value formats reject the commands for values HCM v2 does not have: the upstream host and connection, TLS details, byte counts and durations, response flags, metadata and filter state, tracing, gRPC status, virtual clusters, `DOWNSTREAM_DIRECT_LOCAL_*`, `QUERY_PARAMS`, `COALESCE`, `ACCESS_LOG_TYPE`, and `REQUESTED_SERVER_NAME` with arguments. Times have millisecond precision, and `UPSTREAM_CLUSTER` is the cluster's name, not its `alt_stat_name`. | A module cannot learn these from Envoy, or HCM v2 does not track them yet. | Widened as needed |
| The connection manager's timeouts are enforced, but `stream_flush_timeout` and a route's `flush_timeout` are not, as HCM v2 has no write buffer limits, and `max_connection_duration_jitter` and `drain_timeout_jitter` are ignored. A route that a filter picks again after clearing the route cache changes the stream timeouts only when the router reads it. Timers are not scaled under overload. | Not implemented. | Phase 2 |
| A `typed_config` or `typed_per_filter_config` value wrapped in a `TypedStruct` is rejected, where the HCM finds the filter by the type it wraps. | Not implemented. | Widened as needed |
| No access logs, stats, tracing, overload or drain handling. | Not implemented. | Not planned yet |

## Dynamic module HTTP filters

| Difference | Reason | Plan |
|---|---|---|
| Modules must be built against the v2 ABI (`envoy_dynamic_module_v2_*` symbols); a module built for Envoy's HTTP filter does not load. | HCM v2 defines the callbacks itself, without HTTP filter support in Envoy. | How SDKs build v2 modules is undecided |
| A module can read and change headers and bodies, read its per-route configuration, set the buffer limit, send a local reply, continue a stream it stopped from one of its later hooks or, through a scheduler, from another thread, and log. A module that imports any other callback, such as metadata, filter state or attributes, fails to load. | Not implemented. | Phase 4 |
| A module's per-route configuration is destroyed on the thread that drops the route configuration last, which can be a worker thread, where Envoy defers that to the main thread. | HCM v2 has no main thread dispatcher to defer to. | Accepted |
| A buffered body is within reach only from the hooks of its own direction, where Envoy's `decodingBuffer()` and `encodingBuffer()` can be read from any hook. A body is always one chunk. | HCM v2 hands a filter its buffer for the hook that runs. | Accepted |
| A module cannot start a buffered body from a headers hook when a body follows: `append_body` returns false, where Envoy buffers the data without ever sending it on. A buffered body a module starts from a body hook it then continues from is sent on before the chunk. | Envoy's behavior there loses the data. | Accepted |
| A body over the buffer limit that a filter streams, after `StopIterationAndWatermark`, `StopAllIterationAndWatermark` or a module's `append_body`, applies no backpressure: HCM v2 keeps reading where Envoy stops reading from the downstream connection or the upstream until the buffer drains. A body a filter buffers past the limit gets the `413` or `500` Envoy sends. | Network filters have no flow control here yet. | Phase 4 |
