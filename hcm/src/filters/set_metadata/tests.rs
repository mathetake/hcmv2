use super::*;
use crate::config_env::scoped;
use crate::config_env::tests::FakeConfigEnv;
use crate::downstream::tests::FakeConnection;
use crate::filter_state::{LifeSpan, ModuleObject, Object};
use crate::filters::testing::FakeCallbacks;
use crate::metadata;
use crate::metrics::Update;
use envoy_types::pb::google::protobuf::{BoolValue, ListValue, StringValue};
use proto::FilterStateSource;
use std::collections::BTreeMap;

const CTX: FactoryContext = FactoryContext {
  stat_prefix: "ingress",
  filter_name: "set_metadata",
  local_cluster: "",
};

/// A struct of `fields`, given as JSON values.
fn structure(fields: serde_json::Value) -> Struct {
  let serde_json::Value::Object(fields) = fields else {
    panic!("not an object");
  };
  crate::with(|s: &mut Struct| {
    for (k, v) in fields {
      s.fields.insert(k, value(v));
    }
  })
}

fn value(v: serde_json::Value) -> envoy_types::pb::google::protobuf::Value {
  metadata::value(match v {
    serde_json::Value::Null => Kind::NullValue(0),
    serde_json::Value::Bool(b) => Kind::BoolValue(b),
    serde_json::Value::Number(n) => Kind::NumberValue(n.as_f64().unwrap()),
    serde_json::Value::String(s) => Kind::StringValue(s),
    serde_json::Value::Array(a) => Kind::ListValue(crate::with(|l: &mut ListValue| {
      l.values = a.into_iter().map(value).collect();
    })),
    o @ serde_json::Value::Object(_) => Kind::StructValue(structure(o)),
  })
}

fn untyped(ns: &str, overwrite: bool, fields: serde_json::Value) -> proto::Metadata {
  crate::with(|m: &mut proto::Metadata| {
    m.metadata_namespace = ns.to_string();
    m.allow_overwrite = overwrite;
    m.value = Some(structure(fields));
  })
}

fn typed(ns: &str, overwrite: bool, text: &str) -> proto::Metadata {
  crate::with(|m: &mut proto::Metadata| {
    m.metadata_namespace = ns.to_string();
    m.allow_overwrite = overwrite;
    m.typed_value = Some(string(text));
  })
}

fn from_state(ns: &str, overwrite: bool, key: &str) -> proto::Metadata {
  crate::with(|m: &mut proto::Metadata| {
    m.metadata_namespace = ns.to_string();
    m.allow_overwrite = overwrite;
    m.filter_state = Some(crate::with(|f: &mut FilterStateSource| {
      f.key = key.to_string();
    }));
  })
}

fn string(text: &str) -> Any {
  crate::pack(&text.to_string())
}

fn config(metadata: Vec<proto::Metadata>) -> proto::Config {
  crate::with(|c: &mut proto::Config| c.metadata = metadata)
}

/// One set metadata filter, and what it counts.
struct Harness {
  factory: Box<dyn HttpFilterFactory>,
  route: Option<RouteConfig>,
  env: FakeConfigEnv,
  conn: FakeConnection,
}

impl Harness {
  fn new(filter: &proto::Config, route: Option<&proto::Config>) -> Self {
    let mut env = FakeConfigEnv::default();
    let (factory, route) = scoped(&mut env, || {
      let factory = new_factory(&CTX, &filter.encode_to_vec()).unwrap();
      let route = route.map(|r| new_route_config(&r.encode_to_vec()).unwrap());
      (factory, route)
    });
    Self {
      factory,
      route,
      env,
      conn: FakeConnection::default(),
    }
  }

  /// What was counted since this was last asked, by the names of the stats.
  fn counted(&mut self) -> BTreeMap<String, u64> {
    let mut counted = BTreeMap::new();
    for (id, update) in std::mem::take(&mut self.conn.metrics) {
      let name = &self.env.defined[id - 10].1;
      let Update::Increment(n) = update else {
        panic!("{name} is not a counter");
      };
      *counted.entry(name.to_string()).or_default() += n;
    }
    counted
  }

  /// The dynamic metadata after a request, which starts with `metadata` and `state`.
  fn request(&mut self, metadata: Metadata, state: FilterState) -> Metadata {
    let mut cb = FakeCallbacks::with_request(&[]);
    cb.dynamic_metadata = metadata;
    cb.filter_state = state;
    cb.route = self.route.clone();
    let mut filter = self.factory.create();
    crate::downstream::scoped(&mut self.conn, || {
      assert_eq!(
        filter.on_request_headers(&mut cb, true),
        HeadersStatus::Continue
      );
    });
    cb.dynamic_metadata
  }
}

fn with_namespace(ns: &str, fields: serde_json::Value) -> Metadata {
  crate::with(|m: &mut Metadata| {
    m.filter_metadata.insert(ns.to_string(), structure(fields));
  })
}

#[test]
fn a_namespace_is_set_and_merged_into_only_when_allowed() {
  let c = config(vec![
    untyped("a", false, serde_json::json!({"x": 1})),
    untyped("b", true, serde_json::json!({"x": 2})),
  ]);
  let mut h = Harness::new(&c, None);
  let m = h.request(Metadata::default(), FilterState::default());
  assert_eq!(
    m.filter_metadata["a"],
    structure(serde_json::json!({"x": 1}))
  );
  assert_eq!(
    m.filter_metadata["b"],
    structure(serde_json::json!({"x": 2}))
  );
  assert!(h.counted().is_empty());

  // A namespace that is there already is left alone, and counted, unless the entry may
  // overwrite it.
  let before = with_namespace("a", serde_json::json!({"y": true}));
  let mut m = h.request(before.clone(), FilterState::default());
  assert_eq!(
    m.filter_metadata.remove("a"),
    before.filter_metadata.get("a").cloned()
  );
  assert_eq!(
    h.counted(),
    [("http.ingress.set_metadata.overwrite_denied".to_string(), 1)].into()
  );
}

#[test]
fn overwriting_merges_structs_appends_lists_and_replaces_the_rest() {
  let c = config(vec![untyped(
    "ns",
    true,
    serde_json::json!({
      "scalar": "new",
      "kind": 7,
      "list": [3],
      "nested": {"b": 2, "deeper": {"d": 4}},
      "added": null,
    }),
  )]);
  let mut h = Harness::new(&c, None);
  let before = with_namespace(
    "ns",
    serde_json::json!({
      "scalar": "old",
      "kind": "a string",
      "list": [1, 2],
      "nested": {"a": 1, "b": 1, "deeper": {"c": 3}},
      "kept": false,
    }),
  );
  let m = h.request(before, FilterState::default());
  assert_eq!(
    m.filter_metadata["ns"],
    structure(serde_json::json!({
      "scalar": "new",
      "kind": 7,
      "list": [1, 2, 3],
      "nested": {"a": 1, "b": 2, "deeper": {"c": 3, "d": 4}},
      "kept": false,
      "added": null,
    }))
  );
  assert!(h.counted().is_empty());
}

#[test]
fn typed_values_are_set_after_untyped_ones_and_kept_unless_overwritten() {
  // The typed entry comes first in the configuration, but Envoy applies the untyped ones first:
  // the second typed entry for `t` is denied either way.
  let c = config(vec![
    typed("t", false, "first"),
    untyped("u", false, serde_json::json!({"k": "v"})),
    typed("t", false, "second"),
    typed("o", true, "replaced"),
  ]);
  let mut h = Harness::new(&c, None);
  let before = crate::with(|m: &mut Metadata| {
    m.typed_filter_metadata
      .insert("o".to_string(), string("old"));
  });
  let m = h.request(before, FilterState::default());
  assert_eq!(m.typed_filter_metadata["t"], string("first"));
  assert_eq!(m.typed_filter_metadata["o"], string("replaced"));
  assert_eq!(
    m.filter_metadata["u"],
    structure(serde_json::json!({"k": "v"}))
  );
  assert_eq!(
    h.counted(),
    [("http.ingress.set_metadata.overwrite_denied".to_string(), 1)].into()
  );
}

#[test]
fn objects_of_the_filter_state_become_typed_metadata() {
  let c = config(vec![
    from_state("bytes", false, "s.bytes"),
    from_state("bool", false, "s.bool"),
    from_state("hits", false, crate::filters::global_ratelimit::HITS_ADDEND),
    from_state("typed", false, "s.typed"),
    from_state("missing", false, "s.missing"),
    from_state("module", false, "s.module"),
  ]);
  let mut h = Harness::new(&c, None);
  let mut state = FilterState::default();
  let chain = LifeSpan::FilterChain;
  state.set("s.bytes", Object::Bytes(b"text".to_vec()), chain);
  state.set("s.bool", Object::Bool(true), chain);
  let hits = crate::filters::global_ratelimit::HITS_ADDEND;
  state.set(hits, Object::Typed(b"5".to_vec()), chain);
  state.set("s.typed", Object::Typed(b"10.0.0.1".to_vec()), chain);
  let module = ModuleObject {
    ptr: std::ptr::null_mut(),
    destructor: None,
  };
  state.set("s.module", Object::Module(Arc::new(module)), chain);
  let m = h.request(Metadata::default(), state);
  let typed = &m.typed_filter_metadata;
  assert_eq!(typed["bytes"], string("text"));
  assert_eq!(
    typed["bool"],
    crate::pack(&crate::with(|b: &mut BoolValue| b.value = true).value)
  );
  assert_eq!(typed["hits"], crate::pack(&5u32));
  assert_eq!(typed["typed"], string("10.0.0.1"));
  assert_eq!(typed.len(), 4);
  assert_eq!(
    h.counted(),
    [
      (
        "http.ingress.set_metadata.filter_state_not_found".to_string(),
        1
      ),
      (
        "http.ingress.set_metadata.filter_state_not_serializable".to_string(),
        1
      ),
    ]
    .into()
  );
  // A wrapper packs as the message Envoy's `StringValue` is.
  assert_eq!(
    typed["bytes"].type_url,
    "type.googleapis.com/google.protobuf.StringValue"
  );
  assert_eq!(
    StringValue::decode(typed["bytes"].value.as_slice())
      .unwrap()
      .value,
    "text"
  );
}

#[test]
fn the_connection_s_objects_are_read_as_its_keys_make_them() {
  let c = config(vec![
    from_state("conn", false, "c.key"),
    from_state("bool", false, "envoy.bool"),
    from_state("typed", false, "c.typed"),
  ]);
  let mut h = Harness::new(&c, None);
  h.conn.bytes.insert("c.key".to_string(), b"v".to_vec());
  h.conn
    .typed
    .insert("envoy.bool".to_string(), b"false".to_vec());
  h.conn.typed.insert("c.typed".to_string(), b"t".to_vec());
  let m = h.request(Metadata::default(), FilterState::default());
  assert_eq!(m.typed_filter_metadata["conn"], string("v"));
  assert_eq!(m.typed_filter_metadata["bool"], crate::pack(&false));
  assert_eq!(m.typed_filter_metadata["typed"], string("t"));
}

#[test]
fn the_route_s_configuration_applies_after_the_filter_s() {
  let filter = config(vec![untyped("ns", false, serde_json::json!({"a": 1}))]);
  let route = config(vec![
    untyped("ns", true, serde_json::json!({"b": 2})),
    untyped("denied", false, serde_json::json!({"c": 3})),
  ]);
  let mut h = Harness::new(&filter, Some(&route));
  let before = with_namespace("denied", serde_json::json!({}));
  let m = h.request(before, FilterState::default());
  assert_eq!(
    m.filter_metadata["ns"],
    structure(serde_json::json!({"a": 1, "b": 2}))
  );
  // The route's stats have no prefix.
  assert_eq!(
    h.counted(),
    [("set_metadata.overwrite_denied".to_string(), 1)].into()
  );
}

#[test]
fn bad_configurations_are_rejected() {
  let error = |c: proto::Config| {
    let mut env = FakeConfigEnv::default();
    scoped(&mut env, || {
      new_factory(&CTX, &c.encode_to_vec()).err().unwrap()
    })
  };
  assert_eq!(
    error(config(vec![
      untyped("ok", false, serde_json::json!({})),
      untyped("", false, serde_json::json!({})),
    ])),
    "Proto constraint validation failed (ConfigValidationError.Metadata[1]: embedded message \
     failed validation | caused by MetadataValidationError.MetadataNamespace: value length must \
     be at least 1 characters)"
  );
  assert_eq!(
    error(config(vec![from_state("ns", false, "")])),
    "Proto constraint validation failed (ConfigValidationError.Metadata[0]: embedded message \
     failed validation | caused by MetadataValidationError.FilterState: embedded message failed \
     validation | caused by FilterStateSourceValidationError.Key: value length must be at least 1 \
     characters)"
  );
  assert_eq!(
    error(crate::with(|c: &mut proto::Config| {
      crate::deprecated::testing::set_metadata_namespace(c, "ns");
    })),
    "envoy.extensions.filters.http.set_metadata.v3.Config.metadata_namespace is deprecated and \
     HCM v2 does not support it"
  );
  assert_eq!(
    error(crate::with(|c: &mut proto::Config| {
      crate::deprecated::testing::set_metadata_value(c, Struct::default());
    })),
    "envoy.extensions.filters.http.set_metadata.v3.Config.value is deprecated and HCM v2 does not \
     support it"
  );
}
