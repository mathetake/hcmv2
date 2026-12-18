//! Envoy's credential injector filter (`envoy.filters.http.credential_injector`): a request gets
//! a header with a credential, which is a generic secret.

use crate::filter::{
  FilterCallbacks,
  HeaderKind,
  HeadersStatus,
  HttpFilter,
  HttpFilterFactory,
  LocalReply,
};
use crate::filters::FactoryContext;
use crate::metrics::Counter;
use crate::secret::GenericSecret;
use envoy_types::pb::envoy::extensions::filters::http::credential_injector::v3::CredentialInjector;
use envoy_types::pb::envoy::extensions::http::injected_credentials::generic::v3::Generic;
use prost::Message;
use std::sync::Arc;

pub const TYPE_URL: &str =
  "type.googleapis.com/envoy.extensions.filters.http.credential_injector.v3.CredentialInjector";
/// The one kind of credential there is here: a generic secret.
const GENERIC_TYPE_URL: &str =
  "type.googleapis.com/envoy.extensions.http.injected_credentials.generic.v3.Generic";

fn invalid(message: &str, field: &str, reason: &str) -> String {
  format!("Proto constraint validation failed ({message}ValidationError.{field}: {reason})")
}

/// The strict `well_known_regex` of a header name, `^:?[0-9a-zA-Z!#$%&'*+-.^_|~\x60]+$`, whose
/// `+-.` is a range that has the comma.
fn valid_header_name(name: &str) -> bool {
  let name = name.strip_prefix(':').unwrap_or(name);
  !name.is_empty()
    && name
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+,-.^_|~`".contains(&b))
}

/// `FilterConfig`, with the `GenericCredentialInjector` that is its injector.
struct Config {
  /// The header that gets the credential, lowercase.
  header: Vec<u8>,
  header_value_prefix: Vec<u8>,
  secret: Arc<GenericSecret>,
  overwrite: bool,
  allow_request_without_credential: bool,
  injected: Counter,
  failed: Counter,
  already_exists: Counter,
}

pub fn new_factory(
  ctx: &FactoryContext,
  config: &[u8],
) -> Result<Box<dyn HttpFilterFactory>, String> {
  let c = CredentialInjector::decode(config).map_err(|e| e.to_string())?;
  let Some(credential) = &c.credential else {
    return Err(invalid(
      "CredentialInjector",
      "Credential",
      "value is required",
    ));
  };
  let typed = credential.typed_config.as_ref();
  let Some(typed) = typed.filter(|t| t.type_url == GENERIC_TYPE_URL) else {
    return Err(format!(
      "Didn't find a registered implementation for '{}' with type URL: '{}'",
      credential.name,
      typed.map_or("", |t| t.type_url.rsplit('/').next().unwrap_or_default()),
    ));
  };
  let generic = Generic::decode(typed.value.as_slice()).map_err(|e| e.to_string())?;
  let Some(secret_config) = &generic.credential else {
    return Err(invalid("Generic", "Credential", "value is required"));
  };
  if secret_config.name.is_empty() {
    return Err(invalid(
      "Generic",
      "Credential",
      "embedded message failed validation | caused by SdsSecretConfigValidationError.Name: value \
       length must be at least 1 characters",
    ));
  }
  if !generic.header.is_empty() && !valid_header_name(&generic.header) {
    return Err(invalid(
      "Generic",
      "Header",
      "value does not match regex pattern \"^:?[0-9a-zA-Z!#$%&\\'*+-.^_|~\\x60]+$\"",
    ));
  }
  let Some(secret) = crate::secret::subscribe(secret_config) else {
    return Err(format!(
      "credential injector: cannot subscribe to the generic secret '{}'",
      secret_config.name
    ));
  };
  let header = if generic.header.is_empty() {
    b"authorization".to_vec()
  } else {
    generic.header.to_ascii_lowercase().into_bytes()
  };
  Ok(Box::new(Factory(Arc::new(Config {
    header,
    header_value_prefix: generic.header_value_prefix.into_bytes(),
    secret,
    overwrite: c.overwrite,
    allow_request_without_credential: c.allow_request_without_credential,
    injected: ctx.counter("credential_injector.injected"),
    failed: ctx.counter("credential_injector.failed"),
    already_exists: ctx.counter("credential_injector.already_exists"),
  }))))
}

struct Factory(Arc<Config>);

impl HttpFilterFactory for Factory {
  fn create(&self) -> Box<dyn HttpFilter> {
    Box::new(Filter(self.0.clone()))
  }
}

struct Filter(Arc<Config>);

impl HttpFilter for Filter {
  /// `decodeHeaders`, with `GenericCredentialInjector::inject`.
  fn on_request_headers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    _end_stream: bool,
  ) -> HeadersStatus {
    let c = &*self.0;
    let Some(h) = cb.headers_mut(HeaderKind::RequestHeaders) else {
      return HeadersStatus::Continue;
    };
    if !c.overwrite && h.get(&c.header).is_some() {
      c.already_exists.inc();
      return HeadersStatus::Continue;
    }
    // A secret that is a file commonly ends with a newline, which no header value has.
    let secret = c.secret.get();
    let end = secret
      .secret
      .iter()
      .rposition(|b| !matches!(b, b'\n' | b'\r'))
      .map_or(0, |last| last + 1);
    let credential = &secret.secret[.. end];
    if credential.is_empty() {
      c.failed.inc();
      if c.allow_request_without_credential {
        return HeadersStatus::Continue;
      }
      cb.send_local_reply(LocalReply {
        status: 401,
        body: b"Failed to inject credential.".to_vec(),
        details: "failed_to_inject_credential".to_string(),
        ..LocalReply::default()
      });
      return HeadersStatus::StopIteration;
    }
    h.set(
      &c.header,
      &[&c.header_value_prefix[..], credential].concat(),
    );
    c.injected.inc();
    HeadersStatus::Continue
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::config_env::scoped;
  use crate::config_env::tests::FakeConfigEnv;
  use crate::downstream::tests::FakeConnection;
  use crate::filters::testing::FakeCallbacks;
  use crate::with;
  use envoy_types::pb::envoy::config::core::v3::data_source::Specifier;
  use envoy_types::pb::envoy::config::core::v3::{DataSource, TypedExtensionConfig};
  use envoy_types::pb::envoy::extensions::transport_sockets::tls::v3 as tls;
  use envoy_types::pb::google::protobuf::Any;

  const CTX: FactoryContext = FactoryContext {
    stat_prefix: "ingress",
    filter_name: "inject",
    local_cluster: "",
  };

  fn credential(type_url: &str, value: Vec<u8>) -> Option<TypedExtensionConfig> {
    Some(with(|t: &mut TypedExtensionConfig| {
      t.name = "envoy.http.injected_credentials.generic".to_string();
      t.typed_config = Some(with(|a: &mut Any| {
        a.type_url = type_url.to_string();
        a.value = value;
      }));
    }))
  }

  fn generic(f: impl FnOnce(&mut Generic)) -> Vec<u8> {
    with(|g: &mut Generic| {
      g.credential = Some(with(|s: &mut tls::SdsSecretConfig| {
        s.name = "token".to_string()
      }));
      f(g);
    })
    .encode_to_vec()
  }

  fn config(generic: Vec<u8>, f: impl FnOnce(&mut CredentialInjector)) -> Vec<u8> {
    with(|c: &mut CredentialInjector| {
      c.credential = credential(GENERIC_TYPE_URL, generic);
      f(c);
    })
    .encode_to_vec()
  }

  /// A serialized `GenericSecret` with the one value `secret`.
  fn secret(secret: &[u8]) -> Vec<u8> {
    with(|s: &mut tls::GenericSecret| {
      s.secret = Some(with(|d: &mut DataSource| {
        d.specifier = Some(Specifier::InlineBytes(secret.to_vec()))
      }));
    })
    .encode_to_vec()
  }

  struct Harness {
    factory: Box<dyn HttpFilterFactory>,
    env: FakeConfigEnv,
    conn: FakeConnection,
  }

  /// What the filter did with a request: the header it has after it and the stat that counted
  /// it, or the stat and the reply.
  #[derive(Debug, PartialEq, Eq)]
  enum Outcome {
    Sent(Option<String>, &'static str),
    Refused(&'static str),
  }

  impl Harness {
    fn new(config: Vec<u8>) -> Self {
      let mut env = FakeConfigEnv::default();
      let factory = scoped(&mut env, || new_factory(&CTX, &config)).unwrap();
      Self {
        factory,
        env,
        conn: FakeConnection::default(),
      }
    }

    /// Envoy has the secret, or an update of it.
    fn deliver(&self, value: &[u8]) {
      let [(name, s)] = &self.env.secrets[..] else {
        panic!("{} secrets", self.env.secrets.len());
      };
      assert_eq!(name, "token");
      assert!(s.update(&secret(value)));
    }

    fn request(&mut self, header: &str, headers: &[(&str, &str)]) -> Outcome {
      let mut cb = FakeCallbacks::with_request(headers);
      let mut filter = self.factory.create();
      let status =
        crate::downstream::scoped(&mut self.conn, || filter.on_request_headers(&mut cb, true));
      let counted: Vec<_> = std::mem::take(&mut self.conn.metrics)
        .iter()
        .map(|(id, _)| self.env.defined[id - 10].1.clone())
        .collect();
      let [counted] = &counted[..] else {
        panic!("{} stats", counted.len());
      };
      let stat = ["injected", "failed", "already_exists"]
        .into_iter()
        .find(|s| *counted == format!("http.ingress.credential_injector.{s}"))
        .unwrap();
      if status == HeadersStatus::Continue {
        assert!(cb.replies.is_empty());
        let value = cb
          .headers(HeaderKind::RequestHeaders)
          .unwrap()
          .get(header.as_bytes());
        return Outcome::Sent(value.map(|v| String::from_utf8_lossy(v).into_owned()), stat);
      }
      assert_eq!(status, HeadersStatus::StopIteration);
      let [r] = &cb.replies[..] else {
        panic!("{} replies", cb.replies.len());
      };
      assert_eq!(r.status, 401);
      assert_eq!(r.body, b"Failed to inject credential.");
      assert_eq!(r.details, "failed_to_inject_credential");
      assert!(r.headers.is_empty());
      Outcome::Refused(stat)
    }
  }

  fn sent(value: &str, stat: &'static str) -> Outcome {
    Outcome::Sent(Some(value.to_string()), stat)
  }

  #[test]
  fn a_request_gets_the_secret_in_the_authorization_header() {
    let mut h = Harness::new(config(generic(|_| {}), |_| {}));
    // Until Envoy has the secret, there is nothing to inject.
    assert_eq!(h.request("authorization", &[]), Outcome::Refused("failed"));
    h.deliver(b"Bearer abc");
    assert_eq!(
      h.request("authorization", &[]),
      sent("Bearer abc", "injected")
    );
    // A request that has the header keeps it.
    assert_eq!(
      h.request("authorization", &[("authorization", "mine")]),
      sent("mine", "already_exists")
    );
    // An update of the secret is what the next request gets.
    h.deliver(b"Bearer def");
    assert_eq!(
      h.request("authorization", &[]),
      sent("Bearer def", "injected")
    );
  }

  #[test]
  fn the_header_and_a_prefix_of_its_value_are_configured() {
    let generic = generic(|g| {
      g.header = "X-Credential".to_string();
      g.header_value_prefix = "Basic ".to_string();
    });
    let mut h = Harness::new(config(generic, |c| c.overwrite = true));
    h.deliver(b"abc");
    assert_eq!(
      h.request("x-credential", &[]),
      sent("Basic abc", "injected")
    );
    // The credential replaces the one a request came with, and no other header.
    assert_eq!(
      h.request("x-credential", &[("x-credential", "mine")]),
      sent("Basic abc", "injected")
    );
    assert_eq!(
      h.request("authorization", &[("authorization", "mine")]),
      sent("mine", "injected")
    );
  }

  #[test]
  fn the_line_ends_that_a_secret_ends_with_are_not_part_of_it() {
    let mut h = Harness::new(config(generic(|_| {}), |_| {}));
    h.deliver(b"abc\r\n\n");
    assert_eq!(h.request("authorization", &[]), sent("abc", "injected"));
    h.deliver(b"a\nbc\n");
    assert_eq!(h.request("authorization", &[]), sent("a\nbc", "injected"));
    // A secret of nothing else is no credential.
    for empty in [&b"\n"[..], b"\r\n\r\n", b""] {
      h.deliver(empty);
      assert_eq!(h.request("authorization", &[]), Outcome::Refused("failed"));
    }
  }

  #[test]
  fn a_request_goes_on_without_a_credential_when_allowed() {
    let mut h = Harness::new(config(generic(|_| {}), |c| {
      c.allow_request_without_credential = true;
    }));
    assert_eq!(
      h.request("authorization", &[]),
      Outcome::Sent(None, "failed")
    );
    assert_eq!(
      h.request("authorization", &[("authorization", "mine")]),
      sent("mine", "already_exists")
    );
    h.deliver(b"abc");
    assert_eq!(h.request("authorization", &[]), sent("abc", "injected"));
  }

  #[test]
  fn rejects_what_envoy_rejects() {
    let rejected = |config: Vec<u8>| {
      let mut env = FakeConfigEnv::default();
      scoped(&mut env, || new_factory(&CTX, &config))
        .err()
        .unwrap()
    };
    assert!(rejected(b"\xff".to_vec()).contains("decode"));
    assert_eq!(
      rejected(CredentialInjector::default().encode_to_vec()),
      "Proto constraint validation failed (CredentialInjectorValidationError.Credential: value is \
       required)"
    );
    // A credential of another kind, such as the OAuth2 one, and one of no kind.
    let other = "type.googleapis.com/envoy.extensions.http.injected_credentials.oauth2.v3.OAuth2";
    let c = with(|c: &mut CredentialInjector| c.credential = credential(other, Vec::new()));
    assert_eq!(
      rejected(c.encode_to_vec()),
      "Didn't find a registered implementation for 'envoy.http.injected_credentials.generic' with \
       type URL: 'envoy.extensions.http.injected_credentials.oauth2.v3.OAuth2'"
    );
    let c = with(|c: &mut CredentialInjector| {
      c.credential = Some(with(|t: &mut TypedExtensionConfig| {
        t.name = "none".to_string()
      }));
    });
    assert_eq!(
      rejected(c.encode_to_vec()),
      "Didn't find a registered implementation for 'none' with type URL: ''"
    );
    assert!(rejected(config(b"\xff".to_vec(), |_| {})).contains("decode"));
    assert_eq!(
      rejected(config(Generic::default().encode_to_vec(), |_| {})),
      "Proto constraint validation failed (GenericValidationError.Credential: value is required)"
    );
    let unnamed = generic(|g| g.credential = Some(tls::SdsSecretConfig::default()));
    assert!(rejected(config(unnamed, |_| {})).contains("SdsSecretConfigValidationError.Name"));
    for name in ["a b", "a\n", "a:b", ":", "a(b)"] {
      let named = generic(|g| g.header = name.to_string());
      assert!(
        rejected(config(named, |_| {})).contains("GenericValidationError.Header"),
        "{name:?}"
      );
    }
    for name in [":authority", "X-A_b.c,d", "a`|~"] {
      let named = generic(|g| g.header = name.to_string());
      let mut env = FakeConfigEnv::default();
      assert!(scoped(&mut env, || new_factory(&CTX, &config(named, |_| {}))).is_ok());
    }
    // A secret that Envoy does not have, and a configuration that is created when no secret can
    // be subscribed to.
    let unknown = generic(|g| {
      g.credential = Some(with(|s: &mut tls::SdsSecretConfig| {
        s.name = "unknown".to_string()
      }));
    });
    assert_eq!(
      rejected(config(unknown, |_| {})),
      "credential injector: cannot subscribe to the generic secret 'unknown'"
    );
    assert_eq!(
      new_factory(&CTX, &config(generic(|_| {}), |_| {}))
        .err()
        .unwrap(),
      "credential injector: cannot subscribe to the generic secret 'token'"
    );
  }

  #[test]
  fn the_secret_is_asked_for_with_its_config_source() {
    use envoy_types::pb::envoy::config::core::v3::ConfigSource;
    let over_sds = generic(|g| {
      g.credential = Some(with(|s: &mut tls::SdsSecretConfig| {
        s.name = "token".to_string();
        s.sds_config = Some(ConfigSource::default());
      }));
    });
    let h = Harness::new(config(over_sds, |_| {}));
    assert_eq!(h.env.secrets.len(), 1);
    assert_eq!(
      h.env
        .defined
        .iter()
        .map(|(_, n)| n.as_str())
        .collect::<Vec<_>>(),
      [
        "http.ingress.credential_injector.injected",
        "http.ingress.credential_injector.failed",
        "http.ingress.credential_injector.already_exists",
      ]
    );
  }
}
