use super::*;
use crate::filters::testing::FakeCallbacks;
use crate::with;
use envoy_types::pb::envoy::config::core::v3::Metadata;
use envoy_types::pb::envoy::r#type::matcher::v3::RegexMatcher;

fn pair(key: &str, f: impl FnOnce(&mut KeyValuePair)) -> KeyValuePair {
  with(|p: &mut KeyValuePair| {
    p.key = key.to_string();
    f(p)
  })
}

fn present(header: &str, key: &str) -> ProtoRule {
  with(|r: &mut ProtoRule| {
    r.header = header.to_string();
    r.on_header_present = Some(pair(key, |_| {}));
  })
}

fn rewrite(regex: &str, substitution: &str) -> RegexMatchAndSubstitute {
  with(|r: &mut RegexMatchAndSubstitute| {
    r.pattern = Some(with(|m: &mut RegexMatcher| m.regex = regex.to_string()));
    r.substitution = substitution.to_string();
  })
}

fn config(f: impl FnOnce(&mut proto::Config)) -> Vec<u8> {
  with(f).encode_to_vec()
}

fn filter(f: impl FnOnce(&mut proto::Config)) -> Box<dyn HttpFilter> {
  new_factory(&config(f)).unwrap().create()
}

fn error(f: impl FnOnce(&mut proto::Config)) -> String {
  new_factory(&config(f)).err().unwrap()
}

/// The dynamic metadata a request with `headers` gets from the filter.
fn request(f: &mut dyn HttpFilter, headers: &[(&str, &str)]) -> FakeCallbacks {
  let mut cb = FakeCallbacks::with_request(headers);
  assert_eq!(f.on_request_headers(&mut cb, true), HeadersStatus::Continue);
  cb
}

fn string(v: &str) -> Value {
  with(|x: &mut Value| x.kind = Some(Kind::StringValue(v.to_string())))
}

fn number(n: f64) -> Value {
  with(|x: &mut Value| x.kind = Some(Kind::NumberValue(n)))
}

/// The fields of the namespace, by key.
fn fields(m: &Metadata, ns: &str) -> Vec<(String, Value)> {
  let mut out: Vec<_> = m
    .filter_metadata
    .get(ns)
    .map(|s| s.fields.clone().into_iter().collect())
    .unwrap_or_default();
  out.sort_by(|a: &(String, Value), b| a.0.cmp(&b.0));
  out
}

fn added(f: &mut dyn HttpFilter, headers: &[(&str, &str)]) -> Vec<(String, Value)> {
  fields(&request(f, headers).dynamic_metadata, DEFAULT_NAMESPACE)
}

fn kv(k: &str, v: Value) -> (String, Value) {
  (k.to_string(), v)
}

#[test]
fn validates_proto_constraints() {
  let pgv = |rules: &str, i: usize, cause: &str| {
    format!(
      "Proto constraint validation failed (ConfigValidationError.{rules}[{i}]: embedded message \
       failed validation | caused by {cause})"
    )
  };
  let line_break = "value does not match regex pattern \"^[^\\x00\\n\\r]*$\"";
  assert_eq!(
    error(|c| c.request_rules = vec![present("a\nb", "k")]),
    pgv(
      "RequestRules",
      0,
      &format!("RuleValidationError.Header: {line_break}")
    )
  );
  assert_eq!(
    error(|c| {
      c.response_rules = vec![
        ProtoRule::default(),
        with(|r: &mut ProtoRule| r.cookie = "a\rb".to_string()),
      ]
    }),
    pgv(
      "ResponseRules",
      1,
      &format!("RuleValidationError.Cookie: {line_break}")
    )
  );
  assert_eq!(
    error(|c| c.request_rules = vec![present("a\0", "k")]),
    pgv(
      "RequestRules",
      0,
      &format!("RuleValidationError.Header: {line_break}")
    )
  );
  // Every constraint is checked before the rules are.
  assert_eq!(
    error(|c| {
      c.request_rules = vec![ProtoRule::default()];
      c.response_rules = vec![present("a\n", "k")];
    }),
    pgv(
      "ResponseRules",
      0,
      &format!("RuleValidationError.Header: {line_break}")
    )
  );
  let pair_error = |field: &str, p: KeyValuePair, cause: &str| {
    let e = error(|c| {
      c.request_rules = vec![with(|r: &mut ProtoRule| {
        r.header = "a".to_string();
        if field == "OnHeaderPresent" {
          r.on_header_present = Some(p);
        } else {
          r.on_header_missing = Some(p);
        }
      })]
    });
    assert_eq!(
      e,
      pgv(
        "RequestRules",
        0,
        &format!(
          "RuleValidationError.{field}: embedded message failed validation | caused by \
           KeyValuePairValidationError.{cause}"
        )
      )
    );
  };
  pair_error(
    "OnHeaderPresent",
    pair("", |_| {}),
    "Key: value length must be at least 1 characters",
  );
  pair_error(
    "OnHeaderMissing",
    pair("k", |p| p.r#type = 7),
    "Type: value must be one of the defined enum values",
  );
  let rewrite_cause = "RegexValueRewrite: embedded message failed validation | caused by \
                       RegexMatchAndSubstituteValidationError.";
  pair_error(
    "OnHeaderMissing",
    pair("k", |p| {
      p.regex_value_rewrite = Some(with(|r: &mut RegexMatchAndSubstitute| {
        r.substitution = "x".to_string()
      }))
    }),
    &format!("{rewrite_cause}Pattern: value is required"),
  );
  pair_error(
    "OnHeaderPresent",
    pair("k", |p| p.regex_value_rewrite = Some(rewrite("", "x"))),
    &format!(
      "{rewrite_cause}Pattern: embedded message failed validation | caused by \
       RegexMatcherValidationError.Regex: value length must be at least 1 characters"
    ),
  );
  pair_error(
    "OnHeaderPresent",
    pair("k", |p| p.regex_value_rewrite = Some(rewrite("a", "x\ny"))),
    &format!("{rewrite_cause}Substitution: {line_break}"),
  );
  // An unknown encoding is no encoding.
  let mut f = filter(|c| {
    c.request_rules = vec![with(|r: &mut ProtoRule| {
      r.header = "a".to_string();
      r.on_header_present = Some(pair("k", |p| p.encode = 9));
    })]
  });
  assert_eq!(added(&mut *f, &[("a", "aGk")]), [kv("k", string("aGk"))]);
}

#[test]
fn rules_are_checked_as_envoy_checks_them() {
  let rule = |f: &dyn Fn(&mut ProtoRule)| error(|c| c.request_rules = vec![with(f)]);
  assert_eq!(
    rule(&|r| {
      r.header = "a".to_string();
      r.cookie = "b".to_string();
    }),
    "Cannot specify both header and cookie in the same rule"
  );
  assert_eq!(
    rule(&|r| r.on_header_present = Some(pair("k", |_| {}))),
    "One of Cookie or Header option needs to be specified"
  );
  assert_eq!(
    rule(&|r| r.header = "X-A".to_string()),
    "header to metadata filter: rule for header 'x-a' has neither `on_header_present` nor \
     `on_header_missing` set"
  );
  assert_eq!(
    rule(&|r| r.cookie = "C".to_string()),
    "header to metadata filter: rule for cookie 'C' has neither `on_header_present` nor \
     `on_header_missing` set"
  );
  assert_eq!(
    rule(&|r| {
      r.header = "a".to_string();
      r.on_header_present = Some(pair("k", |p| {
        p.value = "v".to_string();
        p.regex_value_rewrite = Some(rewrite("a", "b"));
      }));
    }),
    "Cannot specify both value and regex_value_rewrite"
  );
  assert_eq!(
    rule(&|r| {
      r.cookie = "c".to_string();
      r.remove = true;
      r.on_header_present = Some(pair("k", |_| {}));
    }),
    "Cannot specify remove for cookie"
  );
  assert_eq!(
    rule(&|r| {
      r.header = "a".to_string();
      r.on_header_missing = Some(pair("k", |_| {}));
    }),
    "Cannot specify on_header_missing rule with an empty value"
  );
  assert!(rule(&|r| {
    r.header = "a".to_string();
    r.on_header_present = Some(pair("k", |p| {
      p.regex_value_rewrite = Some(rewrite("(", "b"))
    }));
  })
  .starts_with("invalid regex '('"));
  // A rewrite only for missing headers, which have their value, is still checked.
  assert_eq!(
    error(|c| {
      c.response_rules = vec![
        present("a", "k"),
        with(|r: &mut ProtoRule| r.header = "b".into()),
      ]
    }),
    "header to metadata filter: rule for header 'b' has neither `on_header_present` nor \
     `on_header_missing` set"
  );
  // Only route configurations need rules.
  assert!(new_factory(&[]).is_ok());
  assert_eq!(
    new_route_config(&[]).err().unwrap(),
    "header_to_metadata_filter: Per filter configs must at least specify either request or \
     response rules"
  );
  assert!(new_route_config(&config(|c| c.response_rules = vec![present("a", "k")])).is_ok());
}

#[test]
fn present_headers_set_their_value() {
  let mut f = filter(|c| {
    c.request_rules = vec![
      present("X-A", "a"),
      with(|r: &mut ProtoRule| {
        r.header = "x-b".to_string();
        r.remove = true;
        r.on_header_present = Some(pair("b", |p| p.metadata_namespace = "ns".to_string()));
      }),
      with(|r: &mut ProtoRule| {
        r.header = "x-c".to_string();
        r.on_header_present = Some(pair("c", |p| p.value = "fixed".to_string()));
      }),
    ]
  });
  let cb = request(
    &mut *f,
    &[
      ("x-a", "1"),
      ("x-b", "2"),
      ("x-a", "3"),
      ("x-b", ""),
      ("x-c", ""),
    ],
  );
  assert_eq!(
    fields(&cb.dynamic_metadata, DEFAULT_NAMESPACE),
    [kv("a", string("1,3")), kv("c", string("fixed"))]
  );
  assert_eq!(fields(&cb.dynamic_metadata, "ns"), [kv("b", string("2,"))]);
  let h = cb.request_headers.as_ref().unwrap();
  assert_eq!(h.get_all(b"x-a").len(), 2);
  assert!(!h.contains(b"x-b"));
  // An empty value sets nothing; a header that is not there is not removed or missing.
  assert_eq!(
    added(&mut *f, &[("x-a", ""), ("x-c", "v")]),
    [kv("c", string("fixed"))]
  );
  let cb = request(&mut *f, &[("x-z", "1")]);
  assert!(cb.dynamic_metadata.filter_metadata.is_empty());
}

#[test]
fn missing_headers_set_the_configured_value() {
  let mut f = filter(|c| {
    c.request_rules = vec![with(|r: &mut ProtoRule| {
      r.header = "x-a".to_string();
      r.remove = true;
      r.on_header_missing = Some(pair("a", |p| p.value = "none".to_string()));
    })]
  });
  assert_eq!(added(&mut *f, &[]), [kv("a", string("none"))]);
  // A header that is there, even empty, is not missing; it is removed all the same.
  let cb = request(&mut *f, &[("x-a", "")]);
  assert!(cb.dynamic_metadata.filter_metadata.is_empty());
  assert!(!cb.request_headers.as_ref().unwrap().contains(b"x-a"));
}

#[test]
fn cookies_set_their_value() {
  let mut f = filter(|c| {
    c.request_rules = vec![with(|r: &mut ProtoRule| {
      r.cookie = "session".to_string();
      r.on_header_present = Some(pair("s", |_| {}));
      r.on_header_missing = Some(pair("s", |p| p.value = "none".to_string()));
    })]
  });
  assert_eq!(
    added(
      &mut *f,
      &[("cookie", "a=1; session=\"x y\""), ("cookie", "session=2")]
    ),
    [kv("s", string("x y"))]
  );
  // An empty cookie is missing, and cookies stay.
  let cb = request(&mut *f, &[("cookie", "session=; other=1")]);
  assert_eq!(
    fields(&cb.dynamic_metadata, DEFAULT_NAMESPACE),
    [kv("s", string("none"))]
  );
  assert!(cb.request_headers.as_ref().unwrap().contains(b"cookie"));
  assert_eq!(
    added(&mut *f, &[("cookie", "Session=1")]),
    [kv("s", string("none"))]
  );
}

#[test]
fn regex_rewrites_replace_every_match() {
  let mut f = filter(|c| {
    c.request_rules = vec![with(|r: &mut ProtoRule| {
      r.header = "x-a".to_string();
      r.on_header_present = Some(pair("a", |p| {
        p.regex_value_rewrite = Some(rewrite("^/(\\w+)/.*$|^$", "\\1"))
      }));
    })]
  });
  assert_eq!(
    added(&mut *f, &[("x-a", "/api/v1")]),
    [kv("a", string("api"))]
  );
  assert_eq!(added(&mut *f, &[("x-a", "/x/")]), [kv("a", string("x"))]);
  // A value the rewrite leaves empty sets nothing.
  assert_eq!(added(&mut *f, &[("x-a", "")]), []);
  let mut g = filter(|c| {
    c.request_rules = vec![with(|r: &mut ProtoRule| {
      r.header = "x-a".to_string();
      r.on_header_present = Some(pair("a", |p| {
        p.regex_value_rewrite = Some(rewrite("o", "0"))
      }));
    })]
  });
  assert_eq!(added(&mut *g, &[("x-a", "foo")]), [kv("a", string("f00"))]);
}

#[test]
fn values_take_their_type_and_encoding() {
  let rule = |header: &str, kind: ValueType, base64: bool| {
    with(|r: &mut ProtoRule| {
      r.header = header.to_string();
      r.on_header_present = Some(pair(header, |p| {
        p.r#type = kind as i32;
        if base64 {
          p.encode = ValueEncode::Base64 as i32;
        }
      }));
    })
  };
  let mut f = filter(|c| {
    c.request_rules = vec![
      rule("n", ValueType::Number, false),
      rule("p", ValueType::ProtobufValue, true),
      rule("b", ValueType::String, true),
    ]
  });
  let value = base64::Engine::encode(
    &base64::engine::general_purpose::STANDARD,
    string("v").encode_to_vec(),
  );
  assert_eq!(
    added(
      &mut *f,
      &[("n", " \t+2.5e1\x0b"), ("p", &value), ("b", "aGk==")]
    ),
    [
      kv("b", string("hi")),
      kv("n", number(25.0)),
      kv("p", string("v"))
    ]
  );
  for n in ["x", "1e", "0x10", "+-1", ""] {
    assert_eq!(added(&mut *f, &[("n", n)]), [], "{n}");
  }
  assert_eq!(
    added(&mut *f, &[("n", "-inf")]),
    [kv("n", number(f64::NEG_INFINITY))]
  );
  // Bad protobuf and base64 set nothing.
  assert_eq!(added(&mut *f, &[("p", "/w")]), []);
  for b in ["aGk===", "aG", "aGk=x", "a", "==", "aG k"] {
    assert_eq!(added(&mut *f, &[("b", b)]), [], "{b}");
  }
  assert_eq!(added(&mut *f, &[("b", "aGk")]), [kv("b", string("hi"))]);
}

#[test]
fn values_must_be_shorter_than_8_kib() {
  let mut f = filter(|c| c.request_rules = vec![present("x-a", "a")]);
  let long = "v".repeat(MAX_HEADER_VALUE_LEN - 1);
  assert_eq!(added(&mut *f, &[("x-a", &long)]), [kv("a", string(&long))]);
  assert_eq!(added(&mut *f, &[("x-a", &format!("{long}v"))]), []);
}

#[test]
fn later_rules_win_and_other_metadata_stays() {
  let mut f = filter(|c| {
    c.request_rules = vec![
      present("x-a", "k"),
      present("x-b", "k"),
      present("x-c", "c"),
    ]
  });
  let mut cb = FakeCallbacks::with_request(&[("x-a", "1"), ("x-b", "2")]);
  crate::metadata::merge(
    &mut cb.dynamic_metadata,
    DEFAULT_NAMESPACE,
    with(|s: &mut Struct| {
      s.fields.insert("old".to_string(), string("o"));
      s.fields.insert("k".to_string(), string("o"));
    }),
  );
  f.on_request_headers(&mut cb, true);
  assert_eq!(
    fields(&cb.dynamic_metadata, DEFAULT_NAMESPACE),
    [kv("k", string("2")), kv("old", string("o"))]
  );
}

#[test]
fn response_rules_read_response_headers() {
  let mut f = filter(|c| {
    c.request_rules = vec![present("x-req", "req")];
    c.response_rules = vec![with(|r: &mut ProtoRule| {
      r.header = "x-resp".to_string();
      r.remove = true;
      r.on_header_present = Some(pair("resp", |_| {}));
    })];
  });
  let mut cb = request(&mut *f, &[("x-resp", "no")]);
  assert!(cb.dynamic_metadata.filter_metadata.is_empty());
  let mut h = HeaderMap::new();
  h.add(b"x-resp", b"r");
  h.add(b"x-req", b"no");
  cb.response_headers = Some(h);
  assert_eq!(
    f.on_response_headers(&mut cb, false),
    HeadersStatus::Continue
  );
  assert_eq!(
    fields(&cb.dynamic_metadata, DEFAULT_NAMESPACE),
    [kv("resp", string("r"))]
  );
  assert!(!cb.response_headers.as_ref().unwrap().contains(b"x-resp"));
  assert!(cb.request_headers.as_ref().unwrap().contains(b"x-resp"));
  // Without headers, nothing happens.
  let mut cb = FakeCallbacks::default();
  f.on_response_headers(&mut cb, false);
  assert!(cb.dynamic_metadata.filter_metadata.is_empty());
}

#[test]
fn the_most_specific_route_configuration_replaces_the_filter_s() {
  let mut f = filter(|c| {
    c.request_rules = vec![present("x-a", "filter")];
    c.response_rules = vec![present("x-a", "filter")];
  });
  let route = new_route_config(&config(|c| {
    c.response_rules = vec![present("x-a", "route")]
  }))
  .unwrap();
  let mut cb = FakeCallbacks::with_request(&[("x-a", "1")]);
  cb.route = Some(route);
  f.on_request_headers(&mut cb, true);
  assert!(cb.dynamic_metadata.filter_metadata.is_empty());
  // The configuration is read once, for the request.
  cb.route = None;
  let mut h = HeaderMap::new();
  h.add(b"x-a", b"2");
  cb.response_headers = Some(h);
  f.on_response_headers(&mut cb, false);
  assert_eq!(
    fields(&cb.dynamic_metadata, DEFAULT_NAMESPACE),
    [kv("route", string("2"))]
  );
  // Another filter's configuration is not this one's.
  let mut g = filter(|c| c.request_rules = vec![present("x-a", "filter")]);
  let mut cb = FakeCallbacks::with_request(&[("x-a", "1")]);
  cb.route = Some(Arc::new(5u8));
  g.on_request_headers(&mut cb, true);
  assert_eq!(
    fields(&cb.dynamic_metadata, DEFAULT_NAMESPACE),
    [kv("filter", string("1"))]
  );
}

#[test]
fn stats_count_under_the_filter_s_prefix() {
  use crate::config_env::scoped;
  use crate::config_env::tests::FakeConfigEnv;
  use crate::downstream::tests::FakeConnection;
  use crate::metrics::Update;
  let mut env = FakeConfigEnv::default();
  let mut f = scoped(&mut env, || {
    filter(|c| {
      c.stat_prefix = "h".to_string();
      c.request_rules = vec![
        present("x-a", "a"),
        with(|r: &mut ProtoRule| {
          r.header = "x-m".to_string();
          r.on_header_missing = Some(pair("m", |p| {
            p.value = "!".to_string();
            p.encode = ValueEncode::Base64 as i32;
          }));
        }),
        with(|r: &mut ProtoRule| {
          r.header = "x-r".to_string();
          r.on_header_present = Some(pair("r", |p| {
            p.regex_value_rewrite = Some(rewrite(".*", ""))
          }));
        }),
        with(|r: &mut ProtoRule| {
          r.header = "x-e".to_string();
          r.on_header_present = Some(pair("e", |p| {
            p.regex_value_rewrite = Some(rewrite(".*", ""))
          }));
        }),
      ];
      c.response_rules = vec![
        present("x-a", "a"),
        present("x-b", "b"),
        with(|r: &mut ProtoRule| {
          r.header = "x-z".to_string();
          r.on_header_missing = Some(pair("z", |p| p.value = "z".to_string()));
        }),
      ];
    })
  });
  let names: Vec<_> = env.defined.iter().map(|(_, n)| n.as_str()).collect();
  assert_eq!(
    names,
    [
      "http_filter_name.h.request_rules_processed",
      "http_filter_name.h.response_rules_processed",
      "http_filter_name.h.request_metadata_added",
      "http_filter_name.h.response_metadata_added",
      "http_filter_name.h.request_header_not_found",
      "http_filter_name.h.response_header_not_found",
      "http_filter_name.h.base64_decode_failed",
      "http_filter_name.h.header_value_too_long",
      "http_filter_name.h.regex_substitution_failed",
    ]
  );
  let mut conn = FakeConnection::default();
  crate::downstream::scoped(&mut conn, || {
    let mut cb = request(&mut *f, &[("x-a", "1"), ("x-r", "x"), ("x-e", "")]);
    let mut h = HeaderMap::new();
    h.add(b"x-a", &[b'v'; MAX_HEADER_VALUE_LEN]);
    h.add(b"x-b", b"1");
    cb.response_headers = Some(h);
    f.on_response_headers(&mut cb, false);
  });
  // The IDs follow the definitions; the first is request_rules_processed.
  let first = conn.metrics[0].0;
  let counted: Vec<usize> = conn.metrics.iter().map(|(id, _)| id - first).collect();
  // Request: rules processed, metadata added; rules processed, not found, base64 failed; rules
  // processed, regex failed; rules processed, as an empty value the rewrite leaves empty did not
  // fail. Response: rules processed, value too long; rules processed, metadata added; rules
  // processed, not found, metadata added.
  assert_eq!(counted, [0, 2, 0, 4, 6, 0, 8, 0, 1, 7, 1, 3, 1, 5, 3]);
  assert!(conn.metrics.iter().all(|(_, u)| *u == Update::Increment(1)));
  // Without a prefix, nothing is defined.
  let mut env = FakeConfigEnv::default();
  scoped(&mut env, || {
    filter(|c| c.request_rules = vec![present("x-a", "a")])
  });
  assert!(env.defined.is_empty());
}
