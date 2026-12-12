//! Envoy's core response flags (`source/common/stream_info/utility.h`).

macro_rules! flags {
  ($($name:ident => $short:literal, $long:literal;)*) => {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ResponseFlag {
      $($name,)*
    }

    impl ResponseFlag {
      pub const ALL: &'static [ResponseFlag] = &[$(ResponseFlag::$name,)*];

      pub fn short(self) -> &'static str {
        match self {
          $(ResponseFlag::$name => $short,)*
        }
      }

      pub fn long(self) -> &'static str {
        match self {
          $(ResponseFlag::$name => $long,)*
        }
      }
    }
  };
}

flags! {
  FailedLocalHealthCheck => "LH", "FailedLocalHealthCheck";
  NoHealthyUpstream => "UH", "NoHealthyUpstream";
  UpstreamRequestTimeout => "UT", "UpstreamRequestTimeout";
  LocalReset => "LR", "LocalReset";
  UpstreamRemoteReset => "UR", "UpstreamRemoteReset";
  UpstreamConnectionFailure => "UF", "UpstreamConnectionFailure";
  UpstreamConnectionTermination => "UC", "UpstreamConnectionTermination";
  UpstreamOverflow => "UO", "UpstreamOverflow";
  NoRouteFound => "NR", "NoRouteFound";
  DelayInjected => "DI", "DelayInjected";
  FaultInjected => "FI", "FaultInjected";
  RateLimited => "RL", "RateLimited";
  UnauthorizedExternalService => "UAEX", "UnauthorizedExternalService";
  RateLimitServiceError => "RLSE", "RateLimitServiceError";
  DownstreamConnectionTermination => "DC", "DownstreamConnectionTermination";
  UpstreamRetryLimitExceeded => "URX", "UpstreamRetryLimitExceeded";
  StreamIdleTimeout => "SI", "StreamIdleTimeout";
  InvalidEnvoyRequestHeaders => "IH", "InvalidEnvoyRequestHeaders";
  DownstreamProtocolError => "DPE", "DownstreamProtocolError";
  UpstreamMaxStreamDurationReached => "UMSDR", "UpstreamMaxStreamDurationReached";
  ResponseFromCacheFilter => "RFCF", "ResponseFromCacheFilter";
  NoFilterConfigFound => "NFCF", "NoFilterConfigFound";
  DurationTimeout => "DT", "DurationTimeout";
  UpstreamProtocolError => "UPE", "UpstreamProtocolError";
  NoClusterFound => "NC", "NoClusterFound";
  OverloadManager => "OM", "OverloadManagerTerminated";
  DnsResolutionFailed => "DF", "DnsResolutionFailed";
  DropOverLoad => "DO", "DropOverload";
  DownstreamRemoteReset => "DR", "DownstreamRemoteReset";
  UnconditionalDropOverload => "UDO", "UnconditionalDropOverload";
}

impl ResponseFlag {
  pub fn from_short(s: &str) -> Option<Self> {
    Self::ALL.iter().copied().find(|f| f.short() == s)
  }
}

/// The flags of a stream, in the order they were set, as `StreamInfoImpl` keeps them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResponseFlags(Vec<ResponseFlag>);

impl ResponseFlags {
  pub fn set(&mut self, flag: ResponseFlag) {
    if !self.has(flag) {
      self.0.push(flag);
    }
  }

  pub fn has(&self, flag: ResponseFlag) -> bool {
    self.0.contains(&flag)
  }

  pub fn is_empty(&self) -> bool {
    self.0.is_empty()
  }

  pub fn iter(&self) -> impl Iterator<Item = ResponseFlag> + '_ {
    self.0.iter().copied()
  }

  /// `ResponseFlagUtils::toString`: the flags joined by commas, or `-`.
  pub fn format(&self, long: bool) -> String {
    if self.0.is_empty() {
      return "-".to_string();
    }
    self
      .0
      .iter()
      .map(|f| if long { f.long() } else { f.short() })
      .collect::<Vec<_>>()
      .join(",")
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn flags_keep_the_order_they_were_set_in() {
    let mut flags = ResponseFlags::default();
    assert_eq!(flags.format(false), "-");
    assert_eq!(flags.format(true), "-");
    flags.set(ResponseFlag::UpstreamRetryLimitExceeded);
    flags.set(ResponseFlag::UpstreamConnectionFailure);
    flags.set(ResponseFlag::UpstreamRetryLimitExceeded);
    assert_eq!(flags.format(false), "URX,UF");
    assert_eq!(
      flags.format(true),
      "UpstreamRetryLimitExceeded,UpstreamConnectionFailure"
    );
    assert!(flags.has(ResponseFlag::UpstreamConnectionFailure));
    assert!(!flags.has(ResponseFlag::NoRouteFound));
  }

  #[test]
  fn short_names() {
    assert_eq!(ResponseFlag::ALL.len(), 30);
    for f in ResponseFlag::ALL {
      assert_eq!(ResponseFlag::from_short(f.short()), Some(*f));
    }
    assert_eq!(
      ResponseFlag::from_short("OM").map(ResponseFlag::long),
      Some("OverloadManagerTerminated")
    );
    assert_eq!(ResponseFlag::from_short("XX"), None);
  }
}
