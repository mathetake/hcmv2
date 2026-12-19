use super::*;
use crate::filters::testing::FakeCallbacks;
use envoy_types::pb::envoy::config::core::v3::DataSource;
use envoy_types::pb::envoy::extensions::common::aws::v3::{
  AssumeRoleWithWebIdentityCredentialProvider,
  EnvironmentCredentialProvider,
  InlineCredentialProvider,
  InstanceProfileCredentialProvider,
};
use envoy_types::pb::google::protobuf::Duration;

/// 2018-01-02T03:04:00Z, the time of Envoy's signer tests.
const ENVOY_TEST_TIME: u64 = 1_514_862_240;

fn signer(service: &str, credentials: Credentials, query_string: Option<u64>) -> Signer {
  Signer {
    service: service.to_string(),
    region: "region".to_string(),
    providers: vec![Provider::Inline(credentials)],
    excluded: Vec::new(),
    included: Vec::new(),
    query_string,
    normalize: !service.starts_with("s3"),
  }
}

fn akid() -> Credentials {
  Credentials::new("akid", "secret", "")
}

fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
  let mut h = HeaderMap::new();
  for (k, v) in pairs {
    h.add(k.as_bytes(), v.as_bytes());
  }
  h
}

fn header(h: &HeaderMap, key: &str) -> String {
  String::from_utf8_lossy(h.get(key.as_bytes()).unwrap_or_default()).into_owned()
}

fn authorization(region: &str, service: &str, signed: &str, signature: &str) -> String {
  format!(
    "AWS4-HMAC-SHA256 Credential=akid/20180102/{region}/{service}/aws4_request, \
     SignedHeaders={signed}, Signature={signature}"
  )
}

#[test]
fn the_aws_test_suite_get_vanilla_request() {
  // https://docs.aws.amazon.com/IAM/latest/UserGuide/create-signed-request.html and the
  // `get-vanilla` case of the SigV4 test suite.
  let s = Signer {
    service: "service".to_string(),
    region: "us-east-1".to_string(),
    providers: vec![Provider::Inline(Credentials::new(
      "AKIDEXAMPLE",
      "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
      "",
    ))],
    excluded: Vec::new(),
    included: Vec::new(),
    query_string: None,
    normalize: true,
  };
  let mut h = headers(&[
    (":method", "GET"),
    (":path", "/"),
    (":authority", "example.amazonaws.com"),
  ]);
  // 2015-08-30T12:36:00Z.
  s.sign(&mut h, "", 1_440_938_160).unwrap();
  assert_eq!(header(&h, "x-amz-date"), "20150830T123600Z");
  assert_eq!(
    header(&h, "authorization"),
    "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, \
     SignedHeaders=host;x-amz-date, \
     Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
  );
}

#[test]
fn envoy_signer_cases() {
  let s = signer("service", akid(), None);
  let get = || headers(&[(":method", "GET"), (":path", "/")]);
  // `SignDateHeader` and `SignEmptyContentHeader`.
  let mut h = get();
  s.sign(&mut h, HASHED_EMPTY_STRING, ENVOY_TEST_TIME)
    .unwrap();
  assert_eq!(header(&h, "x-amz-date"), "20180102T030400Z");
  assert_eq!(header(&h, "x-amz-content-sha256"), HASHED_EMPTY_STRING);
  assert_eq!(
    header(&h, "authorization"),
    authorization(
      "region",
      "service",
      "x-amz-content-sha256;x-amz-date",
      "4ee6aa9355259c18133f150b139ea9aeb7969c9408ad361b2151f50a516afe42"
    )
  );
  // `SignSecurityTokenHeader`.
  let token = signer("service", Credentials::new("akid", "secret", "token"), None);
  let mut h = get();
  token
    .sign(&mut h, HASHED_EMPTY_STRING, ENVOY_TEST_TIME)
    .unwrap();
  assert_eq!(header(&h, "x-amz-security-token"), "token");
  assert_eq!(
    header(&h, "authorization"),
    authorization(
      "region",
      "service",
      "x-amz-content-sha256;x-amz-date;x-amz-security-token",
      "1d42526aabf7d8b6d7d33d9db43b03537300cc7e6bb2817e349749e0a08f5b5e"
    )
  );
  // `SignContentHeader`.
  let mut h = headers(&[(":method", "POST"), (":path", "/")]);
  let hash = sha256_hex(b"test1234");
  assert_eq!(
    hash,
    "937e8d5fbb48bd4949536cd65b8d35c426b80d2f830c5c308e2cdec422ae2244"
  );
  s.sign(&mut h, &hash, ENVOY_TEST_TIME).unwrap();
  assert_eq!(header(&h, "x-amz-content-sha256"), hash);
  assert_eq!(
    header(&h, "authorization"),
    authorization(
      "region",
      "service",
      "x-amz-content-sha256;x-amz-date",
      "4eab89c36f45f2032d6010ba1adab93f8510ddd6afe540821f3a05bb0253e27b"
    )
  );
  // `SignExtraHeaders`.
  let mut h = get();
  for (k, v) in [("a", "a_value"), ("b", "b_value"), ("c", "c_value")] {
    h.add(k.as_bytes(), v.as_bytes());
  }
  s.sign(&mut h, HASHED_EMPTY_STRING, ENVOY_TEST_TIME)
    .unwrap();
  assert_eq!(
    header(&h, "authorization"),
    authorization(
      "region",
      "service",
      "a;b;c;x-amz-content-sha256;x-amz-date",
      "0940025fcecfef5d7ee30e0a26a0957e116560e374878cd86ef4316c53ae9e81"
    )
  );
  // `SignHostHeader`, with a `host` header of its own and with the `:authority`.
  for host in ["host", ":authority"] {
    let mut h = get();
    h.add(host.as_bytes(), b"www.example.com");
    s.sign(&mut h, HASHED_EMPTY_STRING, ENVOY_TEST_TIME)
      .unwrap();
    assert_eq!(
      header(&h, "authorization"),
      authorization(
        "region",
        "service",
        "host;x-amz-content-sha256;x-amz-date",
        "d9fd9be575a254c924d843964b063d770181d938ae818f5b603ef0575a5ce2cd"
      )
    );
  }
}

#[test]
fn envoy_cases_of_signing_by_service() {
  // `SignHeadersByService`.
  for (service, unsigned, signature) in [
    (
      "s3",
      true,
      "d97cae067345792b78d2bad746f25c729b9eb4701127e13a7c80398f8216a167",
    ),
    (
      "service",
      false,
      "d9fd9be575a254c924d843964b063d770181d938ae818f5b603ef0575a5ce2cd",
    ),
    (
      "es",
      true,
      "0fd9c974bb2ad16c8d8a314dca4f6db151d32cbd04748d9c018afee2a685a02e",
    ),
    (
      "glacier",
      true,
      "8d1f241d77c64cda57b042cd312180f16e98dbd7a96e5545681430f8dbde45a0",
    ),
  ] {
    let s = signer(service, akid(), None);
    let mut h = headers(&[
      (":method", "GET"),
      (":path", "/"),
      ("host", "www.example.com"),
    ]);
    let payload = match unsigned {
      true => UNSIGNED_PAYLOAD,
      false => HASHED_EMPTY_STRING,
    };
    h.set(CONTENT_SHA256, payload.as_bytes());
    s.sign(&mut h, payload, ENVOY_TEST_TIME).unwrap();
    assert_eq!(header(&h, "x-amz-content-sha256"), payload);
    assert_eq!(
      header(&h, "authorization"),
      authorization(
        "region",
        service,
        "host;x-amz-content-sha256;x-amz-date",
        signature
      ),
      "{service}"
    );
  }
}

#[test]
fn envoy_cases_of_signing_the_query_string() {
  // `QueryParameters`.
  let token = Credentials::new("akid", "secret", "token");
  for (path, credentials, signature) in [
    (
      "/example/path",
      akid(),
      "5ab1a13f9d9623b4060507975ae2e656c5cd9dfffcd629a0f6702b1d2114b551",
    ),
    (
      "/",
      akid(),
      "b262c0878e531b09e0d8ce2b451fcd6ffedcfe30bedccd8c0d057243e5e1bdf1",
    ),
    (
      "/?query1=query1&query2=ZZZZZZZZZZ",
      akid(),
      "17b38464e04c3e5d7b4caafd47fd376209087fdc18d08c0980e299accaa5aaf1",
    ),
    (
      "/?query1=query1&query2=ZZZZZZZZZZ",
      token,
      "539c3bf87477012a85ffa129e5db0fc6efcee5b758e3cf4fac393d319977d4ea",
    ),
  ] {
    let s = signer("vpc-lattice-svcs", credentials, Some(5));
    let mut h = headers(&[
      (":method", "GET"),
      (":path", path),
      ("host", "example.service.zz"),
      ("testheader", "value1"),
    ]);
    h.set(CONTENT_SHA256, UNSIGNED_PAYLOAD.as_bytes());
    s.sign(&mut h, UNSIGNED_PAYLOAD, ENVOY_TEST_TIME).unwrap();
    let path = header(&h, ":path");
    assert!(path.contains("X-Amz-Expires=5&"), "{path}");
    assert!(
      path.ends_with(&format!("X-Amz-Signature={signature}"))
        || path.contains(&format!("X-Amz-Signature={signature}&")),
      "{path}"
    );
    assert!(!h.contains(b"authorization") && !h.contains(b"x-amz-date"));
  }
}

#[test]
fn no_credentials_leave_the_request_as_it_is_and_a_request_needs_a_method_and_path() {
  let s = signer("service", Credentials::default(), None);
  let mut h = headers(&[(":method", "GET"), (":path", "/")]);
  s.sign(&mut h, HASHED_EMPTY_STRING, ENVOY_TEST_TIME)
    .unwrap();
  assert!(!h.contains(b"authorization"));
  // The content hash is set all the same.
  assert_eq!(header(&h, "x-amz-content-sha256"), HASHED_EMPTY_STRING);
  let s = signer("service", akid(), None);
  let mut h = headers(&[(":path", "/")]);
  assert_eq!(
    s.sign(&mut h, "", ENVOY_TEST_TIME),
    Err("Message is missing :method header")
  );
  let mut h = headers(&[(":method", "GET")]);
  assert_eq!(
    s.sign(&mut h, "", ENVOY_TEST_TIME),
    Err("Message is missing :path header")
  );
  // An authorization or security token of the request's own goes.
  let mut h = headers(&[
    (":method", "GET"),
    (":path", "/"),
    ("authorization", "mine"),
    ("x-amz-security-token", "mine"),
  ]);
  s.sign(&mut h, "", ENVOY_TEST_TIME).unwrap();
  assert!(!h.contains(b"x-amz-security-token"));
  assert_ne!(header(&h, "authorization"), "mine");
}

#[test]
fn the_proxy_s_own_headers_are_never_signed() {
  let c = config(
    &config_proto(|c| c.credential_provider = inline("a", "s")),
    "p.",
  )
  .unwrap();
  let h = headers(&[
    ("x-forwarded-for", "1.2.3.4"),
    ("x-forwarded-proto", "http"),
    ("x-amzn-trace-id", "t"),
    ("x-forwarded-host", "h"),
  ]);
  let signed: Vec<Vec<u8>> = c.signer.canonical_headers(&h).into_keys().collect();
  assert_eq!(signed, [b"x-forwarded-host".to_vec()]);
}

#[test]
fn canonical_headers_follow_envoy() {
  let s = signer("service", akid(), None);
  let names = |h: &HeaderMap, s: &Signer| {
    s.canonical_headers(h)
      .into_iter()
      .map(|(k, v)| {
        format!(
          "{}={}",
          String::from_utf8_lossy(&k),
          String::from_utf8_lossy(&v)
        )
      })
      .collect::<Vec<_>>()
  };
  // Pseudo-headers but the `:authority` are skipped, values of a name are joined, and whitespace
  // is trimmed and collapsed.
  let h = headers(&[
    (":method", "GET"),
    (":authority", "example.com:443"),
    ("d", "1"),
    ("d", "2"),
    ("all", "    all  \t  value    "),
    ("empty", ""),
  ]);
  assert_eq!(
    names(&h, &s),
    ["all=all value", "d=1,2", "host=example.com",]
  );
  for (authority, host) in [
    ("example.com:80", "example.com"),
    ("example.com:8080", "example.com:8080"),
    ("[::1]:80", "[::1]:80"),
  ] {
    let h = headers(&[(":authority", authority)]);
    assert_eq!(names(&h, &s), [format!("host={host}")]);
  }
  // Excluded headers are not signed unless they must be, and included ones, when there are any,
  // are the only others signed.
  let exact = |v: &str| {
    StringMatcher::new(&crate::with(|m: &mut StringMatcherProto| {
      m.match_pattern = Some(MatchPattern::Exact(v.to_string()))
    }))
    .unwrap()
  };
  let mut s = signer("service", akid(), None);
  s.excluded = vec![exact("a"), exact("x-amz-a"), exact("content-type")];
  let h = headers(&[
    ("a", "1"),
    ("b", "1"),
    ("x-amz-a", "1"),
    ("content-type", "t"),
  ]);
  assert_eq!(names(&h, &s), ["b=1", "content-type=t", "x-amz-a=1"]);
  s.included = vec![exact("a")];
  assert_eq!(names(&h, &s), ["a=1", "content-type=t", "x-amz-a=1"]);
}

#[test]
fn envoy_canonical_request_cases() {
  let lattice = signer("vpc-lattice-svcs", akid(), None);
  let s3 = signer("s3", akid(), None);
  let request = |s: &Signer, path: &str| {
    String::from_utf8(s.canonical_request(b"GET", path.as_bytes(), &BTreeMap::new(), "h")).unwrap()
  };
  assert_eq!(request(&lattice, ""), "GET\n/\n\n\n\nh");
  assert_eq!(request(&s3, ""), "GET\n/\n\n\n\nh");
  assert_eq!(request(&lattice, "?query"), "GET\n/\nquery=\n\n\nh");
  assert_eq!(request(&s3, "/test@test"), "GET\n/test%40test\n\n\n\nh");
  assert_eq!(request(&s3, "/test%40test"), "GET\n/test%40test\n\n\n\nh");
  assert_eq!(
    request(&lattice, "/test@test"),
    "GET\n/test%40test\n\n\n\nh"
  );
  assert_eq!(
    request(&lattice, "/test%40test"),
    "GET\n/test%2540test\n\n\n\nh"
  );
  let with_headers = lattice.canonical_request(
    b"GET",
    b"",
    &[("header1", "value1"), ("header2", "value2")]
      .iter()
      .map(|(k, v)| (k.as_bytes().to_vec(), v.as_bytes().to_vec()))
      .collect(),
    "h",
  );
  assert_eq!(
    String::from_utf8(with_headers).unwrap(),
    "GET\n/\n\nheader1:value1\nheader2:value2\n\nheader1;header2\nh"
  );
}

#[test]
fn envoy_path_and_query_cases() {
  let normalized = |p: &str| String::from_utf8(normalize_path(p.as_bytes())).unwrap();
  for (path, expected) in [
    ("", "/"),
    ("/", "/"),
    ("/../../", "/"),
    ("///", "/"),
    ("test", "/test"),
    ("test/", "/test/"),
    ("test////test///", "/test/test/"),
    ("/a/b/../c/./d", "/a/c/d"),
    // A `..` above the root is a segment of its own, as in Envoy.
    ("/../a", "///a"),
  ] {
    assert_eq!(normalized(path), expected, "{path}");
  }
  let encoded =
    |p: &str| String::from_utf8(uri_encode_path(&normalize_path(p.as_bytes()))).unwrap();
  assert_eq!(encoded("test$file.txt"), "/test%24file.txt");
  assert_eq!(encoded("/test and test/"), "/test%20and%20test/");
  assert_eq!(encoded("/test%20and%20test/"), "/test%2520and%2520test/");
  assert_eq!(
    String::from_utf8(uri_encode_path(b"test^!@=-_~.")).unwrap(),
    "test%5E%21%40%3D-_~."
  );
  for (query, expected) in [
    ("a=1&b=2", "a=1&b=2"),
    ("a&b", "a=&b="),
    ("a=3&b=1&a=2&a=1", "a=1&a=2&a=3&b=1"),
    ("a=^!@&b=/-_~.", "a=%5E%21%40&b=%2F-_~."),
    ("a=1+2", "a=1%202"),
    ("a=1%2B2", "a=1%2B2"),
    ("a=1%2b2", "a=1%2B2"),
    ("a=1%7E~2", "a=1~~2"),
    ("a=%zz&&b=%4", "a=%25zz&b=%254"),
    (
      "X-Amz-Security-Token=a%2Fb&c=d",
      "X-Amz-Security-Token=a%2Fb&c=d",
    ),
  ] {
    assert_eq!(canonical_query(query.as_bytes()), expected, "{query}");
  }
  assert_eq!(encode_query_component(b"^!@/-_~."), "%5E%21%40%2F-_~.");
  assert_eq!(encode_query_component(b"?=&"), "%3F%3D%26");
  assert!(uri_path_encoded(b"/path%20with%20spaces"));
  assert!(uri_path_encoded(b"/path/with%singlepercent"));
  assert!(!uri_path_encoded(b"/file@name.txt"));
  assert_eq!(url_encode("a/b+c=~"), "a%2Fb%2Bc%3D%7E");
}

#[test]
fn query_parameters_are_rebuilt_in_the_order_of_their_names() {
  let rebuilt = |path: &str| {
    String::from_utf8(QueryParams::parse(path.as_bytes()).replace_query(path.as_bytes())).unwrap()
  };
  assert_eq!(rebuilt("/p?b=2&a=1&b=1"), "/p?a=1&b=2&b=1");
  assert_eq!(rebuilt("/p?a&&b"), "/p?=&a=&b=");
  assert_eq!(rebuilt("/p?a&"), "/p?a=");
  assert_eq!(rebuilt("/p?"), "/p");
  assert_eq!(rebuilt("/p"), "/p");
}

#[test]
fn whitespace_is_trimmed_and_runs_keep_their_last() {
  for (value, expected) in [
    ("    leading value", "leading value"),
    ("trailing value    ", "trailing value"),
    ("internal    value", "internal value"),
    ("a \t\tb", "a\tb"),
    ("   ", ""),
  ] {
    assert_eq!(
      remove_extra_whitespace(value.as_bytes()),
      expected.as_bytes(),
      "{value:?}"
    );
  }
}

#[test]
fn dates_are_utc() {
  assert_eq!(
    dates(ENVOY_TEST_TIME),
    ("20180102T030400Z".to_string(), "20180102".to_string())
  );
  assert_eq!(
    dates(951_782_400 + 86_399),
    ("20000229T235959Z".to_string(), "20000229".to_string())
  );
  assert_eq!(dates(0).1, "19700101");
}

#[test]
fn profiles_of_credentials_files() {
  let file = "[default]\naws_access_key_id = \
              default_access_key\naws_secret_access_key=default_secret\n\n[profile4]\r\n# a \
              comment\nAWS_ACCESS_KEY_ID = profile4_access_key\naws_session_token=  t=1  \
              \n[profile5]\naws_access_key_id = five\n";
  let keys = ["AWS_ACCESS_KEY_ID", "AWS_SESSION_TOKEN"];
  let e = profile_elements(file, "default", &keys);
  assert_eq!(e.get("AWS_ACCESS_KEY_ID").unwrap(), "default_access_key");
  assert!(!e.contains_key("AWS_SESSION_TOKEN"));
  let e = profile_elements(file, "profile4", &keys);
  assert_eq!(e.get("AWS_ACCESS_KEY_ID").unwrap(), "profile4_access_key");
  assert_eq!(e.get("AWS_SESSION_TOKEN").unwrap(), "t=1");
  assert!(profile_elements(file, "missing", &keys).is_empty());

  // A credentials file of the configuration's own, by its profile.
  let provider = |profile: &str| {
    FileProvider::new(&crate::with(|c: &mut CredentialsFileCredentialProvider| {
      c.credentials_data_source = Some(crate::with(|d: &mut DataSource| {
        d.specifier = Some(Specifier::InlineString(file.to_string()))
      }));
      c.profile = profile.to_string();
    }))
  };
  assert_eq!(
    provider("default").credentials(),
    Credentials::new("default_access_key", "default_secret", "")
  );
  // A profile without a secret has no credentials.
  assert!(!provider("profile4").credentials().present());
  assert!(!provider("profile5").credentials().present());
}

#[test]
fn credentials_take_the_parts_that_follow_one_another() {
  assert_eq!(Credentials::new("", "s", "t"), Credentials::default());
  let c = Credentials::new("a", "", "t");
  assert_eq!(
    (
      c.access_key_id.as_deref(),
      c.secret_access_key.as_deref(),
      c.session_token.as_deref()
    ),
    (Some("a"), None, None)
  );
  assert!(!c.present());
  assert!(Credentials::new("a", "s", "").present());
}

fn config_proto(f: impl FnOnce(&mut AwsRequestSigning)) -> AwsRequestSigning {
  crate::with(|c: &mut AwsRequestSigning| {
    c.service_name = "service".to_string();
    c.region = "region".to_string();
    f(c);
  })
}

fn inline(id: &str, secret: &str) -> Option<AwsCredentialProvider> {
  Some(crate::with(|p: &mut AwsCredentialProvider| {
    p.inline_credential = Some(crate::with(|i: &mut InlineCredentialProvider| {
      i.access_key_id = id.to_string();
      i.secret_access_key = secret.to_string();
    }))
  }))
}

fn error(c: AwsRequestSigning) -> String {
  validate(&c)
    .and_then(|()| config(&c, "p.").map(|_| ()))
    .err()
    .unwrap()
}

#[test]
fn bad_configurations_are_rejected() {
  let m = "Proto constraint validation failed (AwsRequestSigningValidationError.";
  let cases = [
    (
      config_proto(|c| c.service_name.clear()),
      format!("{m}ServiceName: value length must be at least 1 characters)"),
    ),
    (
      config_proto(|c| c.match_excluded_headers = vec![StringMatcherProto::default()]),
      format!(
        "{m}MatchExcludedHeaders[0]: embedded message failed validation | caused by field: \
         \"match_pattern\", reason: is required)"
      ),
    ),
    (
      config_proto(|c| {
        c.match_included_headers = vec![crate::with(|m: &mut StringMatcherProto| {
          m.match_pattern = Some(MatchPattern::Prefix(String::new()))
        })]
      }),
      format!(
        "{m}MatchIncludedHeaders[0]: embedded message failed validation | caused by \
         StringMatcherValidationError.Prefix: value length must be at least 1 characters)"
      ),
    ),
    (
      config_proto(|c| {
        c.query_string = Some(crate::with(
          |q: &mut proto::aws_request_signing::QueryString| {
            q.expiration_time = Some(crate::with(|d: &mut Duration| d.seconds = 3601))
          },
        ))
      }),
      format!(
        "{m}QueryString: embedded message failed validation | caused by \
         QueryStringValidationError.ExpirationTime: value must be inside range [1s, 1h0m0s])"
      ),
    ),
    (
      config_proto(|c| {
        c.query_string = Some(crate::with(
          |q: &mut proto::aws_request_signing::QueryString| {
            q.expiration_time = Some(Duration::default())
          },
        ))
      }),
      format!(
        "{m}QueryString: embedded message failed validation | caused by \
         QueryStringValidationError.ExpirationTime: value must be inside range [1s, 1h0m0s])"
      ),
    ),
    (
      config_proto(|c| c.credential_provider = inline("", "s")),
      format!(
        "{m}CredentialProvider: embedded message failed validation | caused by \
         AwsCredentialProviderValidationError.InlineCredential: embedded message failed \
         validation | caused by InlineCredentialProviderValidationError.AccessKeyId: value length \
         must be at least 1 characters)"
      ),
    ),
    (
      config_proto(|c| {
        c.credential_provider = inline("a", "s");
        c.region = "us-east-1,us-west-2".to_string();
      }),
      "SigV4 region string cannot contain wildcards or commas. Region sets can be specified when \
       using signing_algorithm: AWS_SIGV4A."
        .to_string(),
    ),
    (
      config_proto(|c| c.signing_algorithm = SigningAlgorithm::AwsSigv4a as i32),
      "aws_request_signing: signing_algorithm AWS_SIGV4A is not supported yet".to_string(),
    ),
    (
      config_proto(|c| {
        c.credential_provider = Some(crate::with(|p: &mut AwsCredentialProvider| {
          p.custom_credential_provider_chain = true
        }))
      }),
      "Custom credential provider chain must have at least one credential provider".to_string(),
    ),
    (
      config_proto(|c| {
        c.credential_provider = Some(crate::with(|p: &mut AwsCredentialProvider| {
          p.custom_credential_provider_chain = true;
          p.instance_profile_credential_provider =
            Some(InstanceProfileCredentialProvider::default());
        }))
      }),
      "aws_request_signing: credential_provider.instance_profile_credential_provider is not \
       supported yet"
        .to_string(),
    ),
    (
      config_proto(|c| {
        c.credential_provider = Some(crate::with(|p: &mut AwsCredentialProvider| {
          p.assume_role_with_web_identity_provider = Some(crate::with(
            |w: &mut AssumeRoleWithWebIdentityCredentialProvider| w.role_arn = "r".to_string(),
          ));
        }))
      }),
      "aws_request_signing: credential_provider.assume_role_with_web_identity_provider is not \
       supported yet"
        .to_string(),
    ),
  ];
  for (c, expected) in cases {
    assert_eq!(error(c), expected);
  }
  // A custom chain of what a module can read, and the default chain with an instance profile in
  // it, which it skips.
  for p in [
    crate::with(|p: &mut AwsCredentialProvider| {
      p.custom_credential_provider_chain = true;
      p.environment_credential_provider = Some(EnvironmentCredentialProvider::default());
    }),
    crate::with(|p: &mut AwsCredentialProvider| {
      p.instance_profile_credential_provider = Some(InstanceProfileCredentialProvider::default())
    }),
  ] {
    let c = config_proto(|c| c.credential_provider = Some(p));
    assert!(config(&c, "p.").is_ok());
  }
  // A route's.
  let route = |c: AwsRequestSigningPerRoute| new_route_config(&c.encode_to_vec()).err();
  assert_eq!(
    route(crate::with(|r: &mut AwsRequestSigningPerRoute| {
      r.aws_request_signing = Some(config_proto(|_| {}))
    })),
    Some(
      "Proto constraint validation failed (AwsRequestSigningPerRouteValidationError.StatPrefix: \
       value length must be at least 1 characters)"
        .to_string()
    )
  );
  assert_eq!(
    route(crate::with(|r: &mut AwsRequestSigningPerRoute| {
      r.stat_prefix = "r.".to_string();
      r.aws_request_signing = Some(config_proto(|c| c.service_name.clear()));
    })),
    Some(
      "Proto constraint validation failed \
       (AwsRequestSigningPerRouteValidationError.AwsRequestSigning: embedded message failed \
       validation | caused by AwsRequestSigningValidationError.ServiceName: value length must be \
       at least 1 characters)"
        .to_string()
    )
  );
}

fn filter(c: AwsRequestSigning) -> Box<dyn HttpFilter> {
  Factory(Arc::new(config(&c, "p.").unwrap())).create()
}

#[test]
fn a_request_with_a_body_is_signed_with_its_hash_once_it_is_whole() {
  let mut f = filter(config_proto(|c| {
    c.credential_provider = inline("akid", "secret")
  }));
  let mut cb = FakeCallbacks::with_request(&[(":method", "POST"), (":path", "/")]);
  assert_eq!(
    f.on_request_headers(&mut cb, false),
    HeadersStatus::StopIteration
  );
  cb.received = Some(b"test".to_vec());
  assert_eq!(
    f.on_request_body(&mut cb, false),
    DataStatus::StopIterationAndBuffer
  );
  cb.buffered = Some(b"test".to_vec());
  cb.received = Some(b"1234".to_vec());
  assert_eq!(f.on_request_body(&mut cb, true), DataStatus::Continue);
  let h = cb.request_headers.as_ref().unwrap();
  assert_eq!(header(h, "x-amz-content-sha256"), sha256_hex(b"test1234"));
  assert!(header(h, "authorization").starts_with("AWS4-HMAC-SHA256 Credential=akid/"));
}

#[test]
fn a_request_without_a_body_or_with_an_unsigned_payload_is_signed_at_once() {
  for (unsigned, hash) in [(false, HASHED_EMPTY_STRING), (true, UNSIGNED_PAYLOAD)] {
    let mut f = filter(config_proto(|c| {
      c.credential_provider = inline("akid", "secret");
      c.use_unsigned_payload = unsigned;
      c.host_rewrite = "rewritten.example.com".to_string();
    }));
    let mut cb = FakeCallbacks::with_request(&[
      (":method", "PUT"),
      (":authority", "example.com"),
      (":path", "/"),
    ]);
    assert_eq!(
      f.on_request_headers(&mut cb, !unsigned),
      HeadersStatus::Continue
    );
    let h = cb.request_headers.as_ref().unwrap();
    assert_eq!(header(h, ":authority"), "rewritten.example.com");
    assert_eq!(header(h, "x-amz-content-sha256"), hash);
    assert!(h.contains(b"authorization"));
    if unsigned {
      cb.received = Some(b"body".to_vec());
      assert_eq!(f.on_request_body(&mut cb, false), DataStatus::Continue);
    }
  }
}

#[test]
fn a_route_signs_with_its_own_configuration() {
  let mut f = filter(config_proto(|c| {
    c.credential_provider = inline("akid", "secret")
  }));
  let route = config_proto(|c| {
    c.credential_provider = inline("route", "secret");
    c.service_name = "s3".to_string();
  });
  let mut cb = FakeCallbacks::with_request(&[(":method", "GET"), (":path", "/")]);
  cb.route = Some(Arc::new(config(&route, "r.").unwrap()));
  f.on_request_headers(&mut cb, true);
  let h = cb.request_headers.as_ref().unwrap();
  assert!(header(h, "authorization").contains("Credential=route/"));
  assert!(header(h, "authorization").contains("/region/s3/aws4_request"));
}
