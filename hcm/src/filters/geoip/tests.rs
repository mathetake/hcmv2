use super::*;
use crate::config_env::scoped;
use crate::config_env::tests::FakeConfigEnv;
use crate::downstream::tests::FakeConnection;
use crate::filters::testing::FakeCallbacks;
use common::common_geoip_provider_config::{GeolocationFieldKeys, GeolocationHeadersToAdd};
use common::CommonGeoipProviderConfig;
use envoy_types::pb::envoy::config::core::v3::TypedExtensionConfig;
use envoy_types::pb::envoy::extensions::filters::http::geoip::v3::geoip::{
  CustomHeaderConfig,
  XffConfig,
};
use envoy_types::pb::google::protobuf::Any;
use hcm_v2_mmdb as writer;
use std::net::SocketAddr;
use std::path::PathBuf;

const CTX: FactoryContext = FactoryContext {
  stat_prefix: "ingress",
  filter_name: "geoip",
  local_cluster: "",
};

/// A directory of the test's own, with the databases `writer` makes.
struct Databases(PathBuf);

impl Databases {
  fn new(name: &str) -> Self {
    let dir = std::env::temp_dir().join(format!("hcm-v2-geoip-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    for (file, bytes) in [
      ("city.mmdb", writer::city(6)),
      ("city4.mmdb", writer::city(4)),
      ("city28.mmdb", writer::city_with_records(6, 28)),
      ("city32.mmdb", writer::city_with_records(6, 32)),
      ("anon.mmdb", writer::anonymous(6)),
      ("isp.mmdb", writer::isp(6)),
      ("asn.mmdb", writer::asn(6)),
      ("country.mmdb", writer::country(6)),
    ] {
      std::fs::write(dir.join(file), bytes).unwrap();
    }
    std::fs::write(dir.join("not-a-database.mmdb"), b"hello").unwrap();
    Self(dir)
  }

  fn path(&self, file: &str) -> String {
    self.0.join(file).to_str().unwrap().to_string()
  }
}

impl Drop for Databases {
  fn drop(&mut self) {
    let _ = std::fs::remove_dir_all(&self.0);
  }
}

fn keys(pairs: &[(&str, &str)]) -> GeolocationFieldKeys {
  let mut k = GeolocationFieldKeys::default();
  for (field, key) in pairs {
    let key = key.to_string();
    match *field {
      "country" => k.country = key,
      "country_name" => k.country_name = key,
      "city" => k.city = key,
      "region" => k.region = key,
      "asn" => k.asn = key,
      "asn_org" => k.asn_org = key,
      "anon" => k.anon = key,
      "anon_vpn" => k.anon_vpn = key,
      "anon_hosting" => k.anon_hosting = key,
      "anon_tor" => k.anon_tor = key,
      "anon_proxy" => k.anon_proxy = key,
      "isp" => k.isp = key,
      "apple_private_relay" => k.apple_private_relay = key,
      "city_geoname_id" => k.city_geoname_id = key,
      "latitude" => k.latitude = key,
      "longitude" => k.longitude = key,
      "time_zone" => k.time_zone = key,
      "postal_code" => k.postal_code = key,
      "region_name" => k.region_name = key,
      "region_geoname_id" => k.region_geoname_id = key,
      "subregion_geoname_id" => k.subregion_geoname_id = key,
      "country_geoname_id" => k.country_geoname_id = key,
      "continent_geoname_id" => k.continent_geoname_id = key,
      "metro_code" => k.metro_code = key,
      _ => panic!("no field {field}"),
    }
  }
  k
}

fn maxmind(
  set: impl FnOnce(&mut MaxMindConfig),
  field_keys: GeolocationFieldKeys,
) -> MaxMindConfig {
  let mut m = MaxMindConfig::default();
  m.common_provider_config = Some(crate::with(|c: &mut CommonGeoipProviderConfig| {
    c.geo_field_keys = Some(field_keys)
  }));
  set(&mut m);
  m
}

fn geoip(m: &MaxMindConfig, set: impl FnOnce(&mut Geoip)) -> Geoip {
  let mut g = Geoip::default();
  g.provider = Some(crate::with(|p: &mut TypedExtensionConfig| {
    p.name = "envoy.geoip_providers.maxmind".to_string();
    p.typed_config = Some(crate::with(|a: &mut Any| {
      a.type_url = MAXMIND_TYPE_URL.to_string();
      a.value = m.encode_to_vec();
    }));
  }));
  set(&mut g);
  g
}

/// A filter's factory with the stats it defined.
struct Loaded {
  factory: Box<dyn HttpFilterFactory>,
  env: FakeConfigEnv,
}

fn load(g: &Geoip) -> Result<Loaded, String> {
  let mut env = FakeConfigEnv::default();
  let factory = scoped(&mut env, || new_factory(&CTX, &g.encode_to_vec()))?;
  Ok(Loaded { factory, env })
}

fn error(g: &Geoip) -> String {
  load(g).err().unwrap()
}

fn header(name: &str) -> CustomHeaderConfig {
  crate::with(|h: &mut CustomHeaderConfig| h.header_name = name.to_string())
}

fn hops(n: u32) -> XffConfig {
  crate::with(|x: &mut XffConfig| x.xff_num_trusted_hops = n)
}

fn remote(ip: &str) -> Option<SocketAddr> {
  Some(SocketAddr::new(ip.parse().unwrap(), 40000))
}

impl Loaded {
  /// The request with `headers` from `from`: the `x-geo` headers it went on with, and the
  /// counters it counted, without `http.ingress.`.
  fn run(&self, from: Option<SocketAddr>, headers: &[(&str, &str)]) -> (Vec<String>, Vec<String>) {
    let mut cb = FakeCallbacks::with_request(headers);
    cb.remote = from;
    let mut conn = FakeConnection::default();
    let mut filter = self.factory.create();
    let status = crate::downstream::scoped(&mut conn, || filter.on_request_headers(&mut cb, true));
    assert!(matches!(status, HeadersStatus::Continue));
    let counters: Vec<&String> = self
      .env
      .defined
      .iter()
      .filter(|(k, _)| *k == Kind::Counter)
      .map(|(_, n)| n)
      .collect();
    let counted = conn
      .metrics
      .iter()
      .map(|(id, _)| {
        let name = counters[id - 10];
        name
          .strip_prefix("http.ingress.")
          .unwrap_or(name)
          .to_string()
      })
      .collect();
    let headers = cb
      .request_headers
      .unwrap()
      .iter()
      .filter(|(k, _)| k.starts_with(b"x-geo"))
      .map(|(k, v)| {
        format!(
          "{}: {}",
          String::from_utf8_lossy(k),
          String::from_utf8_lossy(v)
        )
      })
      .collect();
    (headers, counted)
  }
}

fn strings(s: &[&str]) -> Vec<String> {
  s.iter().map(|s| s.to_string()).collect()
}

#[test]
fn a_city_database_gives_every_field_of_its_entry() {
  let dbs = Databases::new("city");
  for file in ["city.mmdb", "city4.mmdb", "city28.mmdb", "city32.mmdb"] {
    let m = maxmind(
      |m| m.city_db_path = dbs.path(file),
      keys(&[
        ("country", "x-geo-country"),
        ("country_name", "x-geo-country-name"),
        ("city", "x-geo-city"),
        ("region", "x-geo-region"),
        ("city_geoname_id", "x-geo-city-id"),
        ("latitude", "x-geo-lat"),
        ("longitude", "X-Geo-Lon"),
        ("time_zone", "x-geo-tz"),
        ("postal_code", "x-geo-postal"),
        ("region_name", "x-geo-region-name"),
        ("region_geoname_id", "x-geo-region-id"),
        ("subregion_geoname_id", "x-geo-subregion-id"),
        ("country_geoname_id", "x-geo-country-id"),
        ("continent_geoname_id", "x-geo-continent-id"),
        ("metro_code", "x-geo-metro"),
      ]),
    );
    let loaded = load(&geoip(&m, |_| {})).unwrap();
    let (headers, counted) = loaded.run(remote("81.2.69.142"), &[]);
    assert_eq!(
      headers,
      strings(&[
        "x-geo-city: London",
        "x-geo-region: ENG",
        "x-geo-city-id: 2643743",
        "x-geo-lat: 51.5142",
        "x-geo-lon: -0.0931",
        "x-geo-tz: Europe/London",
        "x-geo-postal: E1",
        "x-geo-region-name: England",
        "x-geo-region-id: 6269131",
        "x-geo-subregion-id: 2648110",
        "x-geo-country: GB",
        "x-geo-country-name: United Kingdom",
        "x-geo-country-id: 2635167",
        "x-geo-continent-id: 6255148",
      ]),
      "{file}: a metro code of 0 is none"
    );
    assert_eq!(
      counted,
      strings(&[
        "maxmind.city_db.hit",
        "maxmind.city_db.total",
        "geoip.total"
      ]),
      "{file}"
    );
  }
}

#[test]
fn an_address_in_no_network_sets_nothing_and_the_city_database_counts_an_error() {
  let dbs = Databases::new("miss");
  let m = maxmind(
    |m| {
      m.city_db_path = dbs.path("city.mmdb");
      m.anon_db_path = dbs.path("anon.mmdb");
    },
    keys(&[("city", "x-geo-city"), ("anon", "x-geo-anon")]),
  );
  let loaded = load(&geoip(&m, |_| {})).unwrap();
  let (headers, counted) = loaded.run(
    remote("10.0.0.1"),
    &[("x-geo-city", "Paris"), ("X-Geo-Anon", "false")],
  );
  assert_eq!(
    headers,
    Vec::<String>::new(),
    "what the client sent is removed"
  );
  assert_eq!(
    counted,
    strings(&[
      "maxmind.city_db.lookup_error",
      "maxmind.city_db.total",
      "maxmind.anon_db.total",
      "geoip.total",
    ])
  );
}

#[test]
fn an_ipv6_address_in_an_ipv4_database_is_an_error_of_the_city_database_only() {
  let dbs = Databases::new("v6");
  let mut w = writer::Writer::new(4, "GeoIP2-Anonymous-IP", 1);
  w.insert(
    "1.2.0.0".parse().unwrap(),
    16,
    writer::Value::map([("is_anonymous", writer::Value::Bool(true))]),
  );
  std::fs::write(dbs.0.join("anon4.mmdb"), w.build()).unwrap();
  let m = maxmind(
    |m| {
      m.city_db_path = dbs.path("city4.mmdb");
      m.anon_db_path = dbs.path("anon4.mmdb");
    },
    keys(&[("city", "x-geo-city"), ("anon", "x-geo-anon")]),
  );
  let loaded = load(&geoip(&m, |_| {})).unwrap();
  let (headers, counted) = loaded.run(remote("2001:218::1"), &[]);
  assert_eq!(headers, Vec::<String>::new());
  assert_eq!(
    counted,
    strings(&[
      "maxmind.city_db.lookup_error",
      "maxmind.city_db.total",
      "maxmind.anon_db.total",
      "geoip.total",
    ])
  );
  let (headers, _) = loaded.run(remote("1.2.3.4"), &[]);
  assert_eq!(headers, strings(&["x-geo-anon: true"]));
}

#[test]
fn an_ipv6_address_is_looked_up_in_an_ipv6_database() {
  let dbs = Databases::new("ipv6");
  let m = maxmind(
    |m| m.city_db_path = dbs.path("city.mmdb"),
    keys(&[("city", "x-geo-city"), ("country", "x-geo-country")]),
  );
  let loaded = load(&geoip(&m, |_| {})).unwrap();
  let (headers, _) = loaded.run(remote("2001:218:1:2::3"), &[]);
  assert_eq!(
    headers,
    strings(&["x-geo-city: Tokyo", "x-geo-country: JP"])
  );
}

#[test]
fn the_anonymous_ip_database_gives_booleans() {
  let dbs = Databases::new("anon");
  let m = maxmind(
    |m| m.anon_db_path = dbs.path("anon.mmdb"),
    keys(&[
      ("anon", "x-geo-anon"),
      ("anon_vpn", "x-geo-anon-vpn"),
      ("anon_hosting", "x-geo-anon-hosting"),
      ("anon_tor", "x-geo-anon-tor"),
      ("anon_proxy", "x-geo-anon-proxy"),
    ]),
  );
  let loaded = load(&geoip(&m, |_| {})).unwrap();
  let (headers, counted) = loaded.run(remote("1.2.3.4"), &[]);
  assert_eq!(
    headers,
    strings(&[
      "x-geo-anon: true",
      "x-geo-anon-vpn: true",
      "x-geo-anon-hosting: true",
    ])
  );
  assert_eq!(
    counted,
    strings(&[
      "maxmind.anon_db.hit",
      "maxmind.anon_db.total",
      "geoip.total"
    ])
  );
  let (headers, _) = loaded.run(remote("71.160.223.45"), &[]);
  assert_eq!(
    headers,
    strings(&[
      "x-geo-anon: true",
      "x-geo-anon-tor: false",
      "x-geo-anon-proxy: true",
    ])
  );
}

#[test]
fn the_isp_database_tells_icloud_private_relay_and_gives_the_asn_without_an_asn_database() {
  let dbs = Databases::new("isp");
  let m = maxmind(
    |m| m.isp_db_path = dbs.path("isp.mmdb"),
    keys(&[
      ("isp", "x-geo-isp"),
      ("apple_private_relay", "x-geo-relay"),
      ("asn", "x-geo-asn"),
      ("asn_org", "x-geo-asn-org"),
    ]),
  );
  let loaded = load(&geoip(&m, |_| {})).unwrap();
  let (headers, counted) = loaded.run(remote("1.128.0.1"), &[]);
  assert_eq!(
    headers,
    strings(&[
      "x-geo-isp: Telstra Internet",
      "x-geo-relay: false",
      "x-geo-asn: 1221",
      "x-geo-asn-org: Telstra Internet",
    ])
  );
  assert_eq!(
    counted,
    strings(&["maxmind.isp_db.hit", "maxmind.isp_db.total", "geoip.total"])
  );
  let (headers, _) = loaded.run(remote("17.1.2.3"), &[]);
  assert_eq!(
    headers,
    strings(&[
      "x-geo-isp: iCloud Private Relay",
      "x-geo-relay: true",
      "x-geo-asn: 714",
    ])
  );
  // An address the database does not have is not a relay's.
  let (headers, counted) = loaded.run(remote("10.1.2.3"), &[]);
  assert_eq!(headers, Vec::<String>::new());
  assert_eq!(counted, strings(&["maxmind.isp_db.total", "geoip.total"]));
}

#[test]
fn the_asn_database_gives_the_asn_before_the_isp_database_does() {
  let dbs = Databases::new("asn");
  let m = maxmind(
    |m| {
      m.asn_db_path = dbs.path("asn.mmdb");
      m.isp_db_path = dbs.path("isp.mmdb");
    },
    keys(&[("asn", "x-geo-asn"), ("asn_org", "x-geo-asn-org")]),
  );
  let loaded = load(&geoip(&m, |_| {})).unwrap();
  let (headers, counted) = loaded.run(remote("1.128.0.1"), &[]);
  assert_eq!(
    headers,
    strings(&["x-geo-asn: 1221", "x-geo-asn-org: Telstra Pty Ltd"])
  );
  assert_eq!(
    counted,
    strings(&["maxmind.asn_db.hit", "maxmind.asn_db.total", "geoip.total"]),
    "the ISP database is not looked up in for the ASN"
  );
}

#[test]
fn the_country_comes_from_the_country_database_when_there_is_one() {
  let dbs = Databases::new("country");
  let m = maxmind(
    |m| {
      m.city_db_path = dbs.path("city.mmdb");
      m.country_db_path = dbs.path("country.mmdb");
    },
    keys(&[("country", "x-geo-country"), ("city", "x-geo-city")]),
  );
  let loaded = load(&geoip(&m, |_| {})).unwrap();
  let (headers, counted) = loaded.run(remote("81.2.69.1"), &[]);
  assert_eq!(
    headers,
    strings(&["x-geo-country: GB", "x-geo-city: London"])
  );
  assert_eq!(
    counted,
    strings(&[
      "maxmind.country_db.hit",
      "maxmind.country_db.total",
      "maxmind.city_db.hit",
      "maxmind.city_db.total",
      "geoip.total",
    ])
  );
  // Without the city's field, the city database is not looked up in.
  let m = maxmind(
    |m| {
      m.city_db_path = dbs.path("city.mmdb");
      m.country_db_path = dbs.path("country.mmdb");
    },
    keys(&[("country", "x-geo-country")]),
  );
  let (_, counted) = load(&geoip(&m, |_| {}))
    .unwrap()
    .run(remote("81.2.69.1"), &[]);
  assert_eq!(
    counted,
    strings(&[
      "maxmind.country_db.hit",
      "maxmind.country_db.total",
      "geoip.total"
    ])
  );
}

#[test]
fn two_fields_with_one_key_give_the_first_value() {
  let dbs = Databases::new("same-key");
  let m = maxmind(
    |m| m.city_db_path = dbs.path("city.mmdb"),
    keys(&[("city", "x-geo"), ("region", "x-geo")]),
  );
  let (headers, _) = load(&geoip(&m, |_| {}))
    .unwrap()
    .run(remote("81.2.69.1"), &[]);
  assert_eq!(headers, strings(&["x-geo: London"]));
}

#[test]
fn the_address_comes_from_the_custom_header_or_xff_and_else_from_the_connection() {
  let dbs = Databases::new("address");
  let m = maxmind(
    |m| m.city_db_path = dbs.path("city.mmdb"),
    keys(&[("city", "x-geo-city")]),
  );
  let custom = load(&geoip(&m, |g| {
    g.custom_header_config = Some(header("X-Real-Client-IP"))
  }))
  .unwrap();
  let from_header = |value: &str| {
    custom
      .run(remote("10.0.0.1"), &[("x-real-client-ip", value)])
      .0
  };
  assert_eq!(from_header("81.2.69.160"), strings(&["x-geo-city: London"]));
  assert_eq!(from_header("2001:218::7"), strings(&["x-geo-city: Tokyo"]));
  assert_eq!(
    from_header("81.2.69.160:80"),
    Vec::<String>::new(),
    "an address that does not parse falls back to the connection's"
  );
  let (headers, _) = custom.run(
    remote("10.0.0.1"),
    &[
      ("x-real-client-ip", "2001:218::7"),
      ("x-real-client-ip", "81.2.69.160"),
    ],
  );
  assert_eq!(headers, strings(&["x-geo-city: Tokyo"]), "the first value");
  let (headers, _) = custom.run(remote("81.2.69.1"), &[]);
  assert_eq!(headers, strings(&["x-geo-city: London"]));

  let xff = load(&geoip(&m, |g| g.xff_config = Some(hops(1)))).unwrap();
  let (headers, _) = xff.run(
    remote("10.0.0.1"),
    &[("x-forwarded-for", "2001:218::1, 81.2.69.7, 10.1.1.1")],
  );
  assert_eq!(headers, strings(&["x-geo-city: London"]));
  let (headers, _) = xff.run(remote("2001:218::1"), &[("x-forwarded-for", "81.2.69.7")]);
  assert_eq!(
    headers,
    strings(&["x-geo-city: Tokyo"]),
    "too few addresses"
  );

  let no_hops = load(&geoip(&m, |g| g.xff_config = Some(XffConfig::default()))).unwrap();
  let (headers, _) = no_hops.run(
    remote("2001:218::1"),
    &[("x-forwarded-for", "81.2.69.7, 10.1.1.1")],
  );
  assert_eq!(headers, strings(&["x-geo-city: Tokyo"]));
}

#[test]
fn a_request_without_an_address_is_skipped() {
  let dbs = Databases::new("skipped");
  let m = maxmind(
    |m| m.city_db_path = dbs.path("city.mmdb"),
    keys(&[("city", "x-geo-city")]),
  );
  let (headers, counted) = load(&geoip(&m, |_| {}))
    .unwrap()
    .run(None, &[("x-geo-city", "Paris")]);
  assert_eq!(headers, Vec::<String>::new());
  assert_eq!(counted, strings(&["geoip.skipped", "geoip.total"]));
}

#[test]
fn configurations_are_validated_as_envoy_validates_them() {
  let dbs = Databases::new("invalid");
  let city = |k: &[(&str, &str)]| maxmind(|m| m.city_db_path = dbs.path("city.mmdb"), keys(k));
  let both = geoip(&city(&[("city", "x-city")]), |g| {
    g.xff_config = Some(XffConfig::default());
    g.custom_header_config = Some(header("x-ip"));
  });
  assert_eq!(
    error(&both),
    "Only one of xff_config or custom_header_config can be set in the geoip filter configuration"
  );
  let empty_header = geoip(&city(&[("city", "x-city")]), |g| {
    g.custom_header_config = Some(CustomHeaderConfig::default())
  });
  assert_eq!(
    error(&empty_header),
    "Proto constraint validation failed (GeoipValidationError.CustomHeaderConfig: embedded \
     message failed validation | caused by CustomHeaderConfigValidationError.HeaderName: value \
     length must be at least 1 characters)"
  );
  assert_eq!(
    error(&geoip(&city(&[]), |g| g.provider = None)),
    "Proto constraint validation failed (GeoipValidationError.Provider: value is required)"
  );
  let other = geoip(&city(&[]), |g| {
    g.provider
      .as_mut()
      .unwrap()
      .typed_config
      .as_mut()
      .unwrap()
      .type_url = "type.googleapis.com/google.protobuf.Struct".to_string()
  });
  assert_eq!(
    error(&other),
    "Didn't find a registered implementation for 'envoy.geoip_providers.maxmind' with type URL: \
     'google.protobuf.Struct'"
  );
  let txt = maxmind(|m| m.city_db_path = "city.txt".to_string(), keys(&[]));
  assert_eq!(
    error(&geoip(&txt, |_| {})),
    "Proto constraint validation failed (MaxMindConfigValidationError.CityDbPath: value does not \
     match regex pattern \"^$|^.*\\\\.mmdb$\")"
  );
  let no_common = maxmind(
    |m| {
      m.city_db_path = dbs.path("city.mmdb");
      m.common_provider_config = None;
    },
    keys(&[]),
  );
  assert_eq!(
    error(&geoip(&no_common, |_| {})),
    "Proto constraint validation failed (MaxMindConfigValidationError.CommonProviderConfig: value \
     is required)"
  );
  assert_eq!(
    error(&geoip(
      &maxmind(|_| {}, keys(&[("city", "x-city")])),
      |_| {}
    )),
    "At least one geolocation database path needs to be configured: city_db_path, isp_db_path, \
     asn_db_path, anon_db_path or country_db_path"
  );
  let missing = maxmind(|m| m.city_db_path = dbs.path("missing.mmdb"), keys(&[]));
  assert_eq!(
    error(&geoip(&missing, |_| {})),
    format!(
      "Unable to open Maxmind database file {}. Error Error opening the specified MaxMind DB file",
      dbs.path("missing.mmdb")
    )
  );
  let garbage = maxmind(
    |m| m.city_db_path = dbs.path("not-a-database.mmdb"),
    keys(&[]),
  );
  assert_eq!(
    error(&geoip(&garbage, |_| {})),
    format!(
      "Unable to open Maxmind database file {}. Error The MaxMind DB file contains invalid \
       metadata",
      dbs.path("not-a-database.mmdb")
    )
  );
  let anon = |k: &[(&str, &str)]| maxmind(|m| m.anon_db_path = dbs.path("anon.mmdb"), keys(k));
  assert_eq!(
    error(&geoip(&anon(&[("city", "x-city")]), |_| {})),
    "city_db_path is required for the configured geo_field_keys"
  );
  assert_eq!(
    error(&geoip(&anon(&[("country", "x-country")]), |_| {})),
    "country_db_path or city_db_path is required for the configured geo_field_keys"
  );
  #[allow(deprecated)]
  let legacy = maxmind(
    |m| {
      m.common_provider_config = Some(crate::with(|c: &mut CommonGeoipProviderConfig| {
        c.geo_headers_to_add = Some(crate::with(|h: &mut GeolocationHeadersToAdd| {
          h.city = "x-city".to_string()
        }))
      }))
    },
    keys(&[]),
  );
  assert_eq!(
    error(&geoip(&legacy, |_| {})),
    "envoy.extensions.geoip_providers.common.v3.CommonGeoipProviderConfig.geo_headers_to_add is \
     deprecated and HCM v2 does not support it"
  );
}

#[test]
fn a_database_file_is_opened_once_for_the_configurations_that_name_it() {
  let dbs = Databases::new("shared");
  let m = maxmind(
    |m| m.city_db_path = dbs.path("city.mmdb"),
    keys(&[("city", "x-geo-city")]),
  );
  let first = load(&geoip(&m, |_| {})).unwrap();
  // The file the first configuration opened is what the second looks up in.
  std::fs::write(dbs.0.join("city.mmdb"), b"replaced").unwrap();
  let second = load(&geoip(&m, |_| {})).unwrap();
  assert_eq!(
    second.run(remote("81.2.69.1"), &[]).0,
    strings(&["x-geo-city: London"])
  );
  let path = dbs.path("city.mmdb");
  assert_eq!(
    second
      .env
      .defined
      .iter()
      .filter(|(_, n)| n.starts_with("maxmind."))
      .map(|(k, n)| (*k, n.clone()))
      .collect::<Vec<_>>(),
    vec![
      (
        Kind::Counter,
        format!("maxmind.city_db.{path}.db_reload_error")
      ),
      (
        Kind::Counter,
        format!("maxmind.city_db.{path}.db_reload_success")
      ),
      (
        Kind::Gauge,
        format!("maxmind.city_db.{path}.db_build_epoch")
      ),
    ]
  );
  assert_eq!(
    second.env.updated,
    vec![(10, Update::Set(1_700_000_000))],
    "the build epoch"
  );
  drop((first, second));
  assert!(
    load(&geoip(&m, |_| {})).is_err(),
    "once no configuration has it, the file is read again"
  );
}

#[test]
fn stats_names_are_sanitized_as_envoy_sanitizes_them() {
  assert_eq!(sanitize_stats_name(".a:b://c:/d\0e."), "a_b_c_d_e");
}

#[test]
fn values_are_formatted_as_envoy_formats_them() {
  use mmdb::Value as V;
  assert_eq!(value(Some(V::U32(0))), None);
  assert_eq!(value(Some(V::U16(0))), None);
  assert_eq!(value(Some(V::U16(7))), Some(b"7".to_vec()));
  assert_eq!(value(Some(V::U64(7))), None);
  assert_eq!(value(Some(V::Bool(false))), Some(b"false".to_vec()));
  assert_eq!(value(Some(V::Double(-0.00004))), Some(b"-0.0000".to_vec()));
  assert_eq!(value(Some(V::Double(1.23456))), Some(b"1.2346".to_vec()));
  assert_eq!(value(Some(V::Float(1.5))), None);
}
