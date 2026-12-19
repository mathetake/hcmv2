use super::*;
use crate::config_env::scoped;
use crate::config_env::tests::FakeConfigEnv;
use crate::downstream::tests::FakeConnection;
use crate::filters::testing::FakeCallbacks;
use crate::metrics::Update;
use crate::runtime::tests::{with_values, Value};
use envoy_types::pb::envoy::config::core::v3::{CidrRange as CidrProto, DataSource};
use envoy_types::pb::google::protobuf::UInt32Value;
use proto::ip_tagging::{IpTag, IpTagHeader};
use std::collections::BTreeMap;

const CTX: FactoryContext = FactoryContext {
  stat_prefix: "ingress",
  filter_name: "ip_tagging",
  local_cluster: "",
};

fn tag(name: &str, ranges: &[(&str, u32)]) -> IpTag {
  crate::with(|t: &mut IpTag| {
    t.ip_tag_name = name.to_string();
    t.ip_list = ranges
      .iter()
      .map(|(prefix, len)| {
        crate::with(|r: &mut CidrProto| {
          r.address_prefix = prefix.to_string();
          r.prefix_len = Some(crate::with(|v: &mut UInt32Value| v.value = *len));
        })
      })
      .collect();
  })
}

fn tags() -> Vec<IpTag> {
  vec![
    tag("internal", &[("10.0.0.0", 8)]),
    tag("lab", &[("10.1.0.0", 16), ("192.168.0.0", 16)]),
    tag("internal", &[("10.1.2.0", 24)]),
    tag("v6", &[("2001:db8::", 32)]),
  ]
}

fn config(set: impl FnOnce(&mut proto::IpTagging)) -> proto::IpTagging {
  crate::with(|c: &mut proto::IpTagging| {
    c.ip_tags = tags();
    set(c);
  })
}

struct Harness {
  factory: Box<dyn HttpFilterFactory>,
  env: FakeConfigEnv,
  conn: FakeConnection,
}

impl Harness {
  fn new(c: &proto::IpTagging) -> Self {
    let mut env = FakeConfigEnv::default();
    let factory = scoped(&mut env, || new_factory(&CTX, &c.encode_to_vec()).unwrap());
    Self {
      factory,
      env,
      conn: FakeConnection::default(),
    }
  }

  fn counted(&mut self) -> BTreeMap<String, u64> {
    let mut counted = BTreeMap::new();
    for (id, update) in std::mem::take(&mut self.conn.metrics) {
      let name = &self.env.defined[id - 10].1;
      let name = name.strip_prefix("http.ingress.ip_tagging.").unwrap();
      let Update::Increment(n) = update else {
        panic!("{name} is not a counter");
      };
      *counted.entry(name.to_string()).or_default() += n;
    }
    counted
  }

  /// The request headers after a request from `remote` with `headers`, and whether the route
  /// cache was cleared.
  fn request(&mut self, remote: &str, headers: &[(&str, &str)]) -> (Vec<(String, String)>, bool) {
    let mut cb = FakeCallbacks::with_request(headers);
    cb.remote = Some(std::net::SocketAddr::new(remote.parse().unwrap(), 1234));
    let mut filter = self.factory.create();
    crate::downstream::scoped(&mut self.conn, || {
      assert_eq!(
        filter.on_request_headers(&mut cb, true),
        HeadersStatus::Continue
      );
    });
    let h = cb.request_headers.as_ref().unwrap();
    let headers = h
      .iter()
      .map(|(k, v)| {
        (
          String::from_utf8_lossy(k).into_owned(),
          String::from_utf8_lossy(v).into_owned(),
        )
      })
      .collect();
    (headers, cb.cleared_route_cache > 0)
  }
}

fn pairs(p: &[(&str, &str)]) -> Vec<(String, String)> {
  p.iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect()
}

#[test]
fn requests_get_the_tags_of_the_ranges_they_are_in() {
  let mut h = Harness::new(&config(|_| {}));
  // Nested ranges give every tag whose range holds the address, each once.
  assert_eq!(
    h.request("10.1.2.3", &[]),
    (pairs(&[("x-envoy-ip-tags", "internal,lab")]), true)
  );
  assert_eq!(
    h.request("10.2.0.1", &[("x-envoy-ip-tags", "before")]),
    (pairs(&[("x-envoy-ip-tags", "before,internal")]), true)
  );
  assert_eq!(
    h.request("2001:db8::1", &[]),
    (pairs(&[("x-envoy-ip-tags", "v6")]), true)
  );
  assert_eq!(h.request("8.8.8.8", &[]), (pairs(&[]), false));
  assert_eq!(
    h.counted(),
    [
      ("internal.hit".to_string(), 2),
      ("lab.hit".to_string(), 1),
      ("v6.hit".to_string(), 1),
      ("no_hit".to_string(), 1),
      ("total".to_string(), 4),
    ]
    .into()
  );
}

#[test]
fn a_header_of_the_configuration_is_set_or_appended_to() {
  let header = |action: HeaderAction| {
    config(|c| {
      c.ip_tag_header = Some(crate::with(|h: &mut IpTagHeader| {
        h.header = "X-Tags".to_string();
        h.action = action as i32;
      }));
    })
  };
  let mut h = Harness::new(&header(HeaderAction::Sanitize));
  let before = [("x-tags", "a"), ("x-tags", "b")];
  assert_eq!(
    h.request("192.168.1.1", &before),
    (pairs(&[("x-tags", "lab")]), true)
  );
  // With no tags, the header is taken out.
  assert_eq!(h.request("8.8.8.8", &before), (pairs(&[]), true));
  assert_eq!(h.request("8.8.8.8", &[]), (pairs(&[]), false));
  let mut h = Harness::new(&header(HeaderAction::AppendIfExistsOrAdd));
  assert_eq!(
    h.request("192.168.1.1", &before),
    (pairs(&[("x-tags", "a,lab"), ("x-tags", "b")]), true)
  );
  assert_eq!(h.request("8.8.8.8", &before), (pairs(&before), false));
}

#[test]
fn the_request_type_and_runtime_pick_requests() {
  let internal = [("x-envoy-internal", "true")];
  let mut h = Harness::new(&config(|c| c.request_type = RequestType::External as i32));
  assert_eq!(h.request("10.0.0.1", &internal).0, pairs(&internal));
  assert_eq!(
    h.request("10.0.0.1", &[]).0,
    pairs(&[("x-envoy-ip-tags", "internal")])
  );
  let mut h = Harness::new(&config(|c| c.request_type = RequestType::Internal as i32));
  assert_eq!(h.request("10.0.0.1", &[]).0, pairs(&[]));
  assert_eq!(h.request("10.0.0.1", &internal).0.len(), 2);
  let mut h = Harness::new(&config(|_| {}));
  with_values(&[(ENABLED, Value::Int(0))], || {
    assert_eq!(h.request("10.0.0.1", &[]).0, pairs(&[]));
  });
  assert_eq!(h.counted(), BTreeMap::new());
}

#[test]
fn tags_can_come_from_a_json_file() {
  let dir = std::env::temp_dir().join(format!("ip_tagging_{}", std::process::id()));
  std::fs::create_dir_all(&dir).unwrap();
  let path = dir.join("tags.json");
  std::fs::write(
    &path,
    r#"{"ipTags": [{"ip_tag_name": "file", "ipList": [{"addressPrefix": "10.0.0.0", "prefix_len": "8"}]}], "other": 1}"#,
  )
  .unwrap();
  let source = |name: &str| {
    Some(crate::with(|d: &mut DataSource| {
      d.specifier = Some(Specifier::Filename(name.to_string()));
    }))
  };
  let c = crate::with(|c: &mut proto::IpTagging| {
    c.ip_tags_datasource = source(path.to_str().unwrap());
  });
  let mut h = Harness::new(&c);
  assert_eq!(
    h.request("10.0.0.1", &[]).0,
    pairs(&[("x-envoy-ip-tags", "file")])
  );
  let error = |c: proto::IpTagging| {
    let mut env = FakeConfigEnv::default();
    scoped(&mut env, || {
      new_factory(&CTX, &c.encode_to_vec()).err().unwrap()
    })
  };
  let with_source =
    |name: &str| crate::with(|c: &mut proto::IpTagging| c.ip_tags_datasource = source(name));
  assert_eq!(
    error(with_source("/tags.txt")),
    "Unsupported file format, unable to parse ip tags from file /tags.txt"
  );
  assert_eq!(
    error(with_source("/missing.json")),
    "unable to create data source 'Invalid path: /missing.json'"
  );
  std::fs::write(&path, r#"{"ip_tags": [{"ip_list": [{"prefix_len": -1}]}]}"#).unwrap();
  assert_eq!(
    error(with_source(path.to_str().unwrap())),
    "unable to create data source 'invalid prefix_len in ip tags file'"
  );
  std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn bad_configurations_are_rejected() {
  let error = |c: proto::IpTagging| {
    let mut env = FakeConfigEnv::default();
    scoped(&mut env, || {
      new_factory(&CTX, &c.encode_to_vec()).err().unwrap()
    })
  };
  assert_eq!(
    error(proto::IpTagging::default()),
    "HTTP IP Tagging Filter requires either ip_tags or ip_tags_datasource to be specified."
  );
  assert_eq!(
    error(config(
      |c| c.ip_tags_datasource = Some(DataSource::default())
    )),
    "Only one of ip_tags or ip_tags_datasource can be configured."
  );
  assert_eq!(
    error(crate::with(|c: &mut proto::IpTagging| {
      c.ip_tags_datasource = Some(crate::with(|d: &mut DataSource| {
        d.specifier = Some(Specifier::InlineString("x".to_string()));
      }));
    })),
    "Cannot load tags from empty filename in datasource."
  );
  assert_eq!(
    error(crate::with(|c: &mut proto::IpTagging| {
      c.ip_tags = vec![tag("a", &[("1.2.3", 8)])];
    })),
    "invalid ip/mask combo '1.2.3/8' (format is <ip>/<# mask bits>)"
  );
  assert_eq!(
    error(config(|c| c.request_type = 7)),
    "Proto constraint validation failed (IPTaggingValidationError.RequestType: value must be one \
     of the defined enum values)"
  );
  assert_eq!(
    error(config(|c| c.ip_tag_header = Some(IpTagHeader::default()))),
    "Proto constraint validation failed (IPTaggingValidationError.IpTagHeader: embedded message \
     failed validation | caused by IpTagHeaderValidationError.Header: value length must be at \
     least 1 characters)"
  );
  assert_eq!(
    error(config(|c| {
      c.ip_tag_header = Some(crate::with(|h: &mut IpTagHeader| {
        h.header = "a\nb".to_string()
      }));
    })),
    "Proto constraint validation failed (IPTaggingValidationError.IpTagHeader: embedded message \
     failed validation | caused by IpTagHeaderValidationError.Header: value does not match regex \
     pattern \"^[^\\x00\\n\\r]*$\")"
  );
  // A prefix longer than its address family's is cut to it.
  let mut env = FakeConfigEnv::default();
  let c = crate::with(|c: &mut proto::IpTagging| c.ip_tags = vec![tag("a", &[("1.2.3.4", 40)])]);
  assert!(scoped(&mut env, || new_factory(&CTX, &c.encode_to_vec())).is_ok());
}
