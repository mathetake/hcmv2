//! Generic secrets: those of Envoy's bootstrap, and those that come over SDS. Envoy has them, and
//! the configuration of the network filter subscribes to the ones its filters name.

use crate::swap::Swap;
use envoy_types::pb::envoy::config::core::v3::data_source::Specifier;
use envoy_types::pb::envoy::config::core::v3::DataSource;
use envoy_types::pb::envoy::extensions::transport_sockets::tls::v3 as tls;
use prost::Message;
use std::collections::HashMap;
use std::sync::Arc;

/// A generic secret as it is at one time.
#[derive(Default, Debug, PartialEq)]
pub struct Value {
  /// `secret`: the one value of the secret, empty when it has none.
  pub secret: Vec<u8>,
  /// `secrets`: the values of a secret that has several, by their names.
  pub secrets: HashMap<String, Vec<u8>>,
}

/// A generic secret that a filter subscribed to. It is empty until Envoy has it, and the workers
/// read it as the main thread replaces it.
pub struct GenericSecret(Swap<Value>);

impl Default for GenericSecret {
  fn default() -> Self {
    Self(Swap::new(Value::default()))
  }
}

impl GenericSecret {
  /// The secret as it is now.
  pub fn get(&self) -> Arc<Value> {
    self.0.get()
  }

  /// Takes the secret as Envoy passes it: a serialized `GenericSecret` with its data sources read
  /// into `inline_bytes`.
  pub fn update(&self, secret: &[u8]) -> bool {
    let Ok(secret) = tls::GenericSecret::decode(secret) else {
      return false;
    };
    let bytes = |source: DataSource| match source.specifier {
      Some(Specifier::InlineBytes(b)) => b,
      Some(Specifier::InlineString(s)) => s.into_bytes(),
      _ => Vec::new(),
    };
    self.0.set(Value {
      secret: secret.secret.map(bytes).unwrap_or_default(),
      secrets: secret
        .secrets
        .into_iter()
        .map(|(name, source)| (name, bytes(source)))
        .collect(),
    });
    true
  }
}

/// Subscribes to the generic secret that `config` names, while the network filter's
/// configuration is created: `secretsProvider` of Envoy's filters, which waits for a secret that
/// comes over SDS. There is none when Envoy cannot subscribe, such as to a static secret that
/// the bootstrap does not have.
pub fn subscribe(config: &tls::SdsSecretConfig) -> Option<Arc<GenericSecret>> {
  crate::config_env::generic_secret(&config.encode_to_vec())
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::with;

  #[test]
  fn a_secret_is_empty_until_envoy_has_it() {
    let secret = GenericSecret::default();
    assert_eq!(*secret.get(), Value::default());

    let source = |bytes: &[u8]| {
      with(|d: &mut DataSource| d.specifier = Some(Specifier::InlineBytes(bytes.to_vec())))
    };
    let update = with(|s: &mut tls::GenericSecret| {
      s.secret = Some(source(b"one"));
      s.secrets.insert("a".to_string(), source(b"\xff\x00"));
      s.secrets.insert("b".to_string(), DataSource::default());
    });
    assert!(secret.update(&update.encode_to_vec()));
    let value = secret.get();
    assert_eq!(value.secret, b"one");
    assert_eq!(value.secrets["a"], b"\xff\x00");
    assert_eq!(value.secrets["b"], b"");

    // What is not a secret leaves the one there is.
    assert!(!secret.update(b"\xff"));
    assert_eq!(secret.get().secret, b"one");

    // An update replaces all of it.
    assert!(secret.update(&[]));
    assert_eq!(*secret.get(), Value::default());
  }
}
