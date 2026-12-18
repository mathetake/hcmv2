//! `envoy.filters.http.geoip` with the MaxMind provider, `envoy.geoip_providers.maxmind`: looks
//! the client's address up in MaxMind databases and puts what it finds in request headers.
//!
//! A database is read once, when the configuration that names it loads: a file that is replaced
//! later is not read again.

mod mmdb;

use super::FactoryContext;
use crate::config_env;
use crate::filter::{FilterCallbacks, HeaderKind, HeadersStatus, HttpFilter, HttpFilterFactory};
use crate::metrics::{Counter, Kind, Update};
use envoy_types::pb::envoy::extensions::filters::http::geoip::v3::Geoip;
use envoy_types::pb::envoy::extensions::geoip_providers::common::v3 as common;
use envoy_types::pb::envoy::extensions::geoip_providers::maxmind::v3::MaxMindConfig;
use prost::Message;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, Weak};

pub const TYPE_URL: &str = "type.googleapis.com/envoy.extensions.filters.http.geoip.v3.Geoip";
const MAXMIND_TYPE_URL: &str =
  "type.googleapis.com/envoy.extensions.geoip_providers.maxmind.v3.MaxMindConfig";

fn invalid(message: &str, field: &str, reason: &str) -> String {
  format!("Proto constraint validation failed ({message}ValidationError.{field}: {reason})")
}

/// `GeoField`: what a lookup can find.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Field {
  Country,
  City,
  Region,
  Asn,
  AsnOrg,
  Anon,
  AnonVpn,
  AnonHosting,
  AnonTor,
  AnonProxy,
  Isp,
  ApplePrivateRelay,
  CityGeonameId,
  Latitude,
  Longitude,
  TimeZone,
  PostalCode,
  RegionName,
  RegionGeonameId,
  SubregionGeonameId,
  CountryGeonameId,
  ContinentGeonameId,
  MetroCode,
  CountryName,
}

const FIELD_COUNT: usize = Field::CountryName as usize + 1;

/// A field and where an entry of a database has it.
struct Lookup {
  field: Field,
  path: &'static [&'static str],
  /// Whether the field says if the value is iCloud Private Relay's ISP, rather than the value.
  private_relay: bool,
}

const fn lookup(field: Field, path: &'static [&'static str]) -> Lookup {
  Lookup {
    field,
    path,
    private_relay: false,
  }
}

const CITY_FIELDS: &[Lookup] = &[
  lookup(Field::City, &["city", "names", "en"]),
  lookup(Field::Region, &["subdivisions", "0", "iso_code"]),
  lookup(Field::CityGeonameId, &["city", "geoname_id"]),
  lookup(Field::Latitude, &["location", "latitude"]),
  lookup(Field::Longitude, &["location", "longitude"]),
  lookup(Field::TimeZone, &["location", "time_zone"]),
  lookup(Field::PostalCode, &["postal", "code"]),
  lookup(Field::RegionName, &["subdivisions", "0", "names", "en"]),
  lookup(Field::RegionGeonameId, &["subdivisions", "0", "geoname_id"]),
  lookup(
    Field::SubregionGeonameId,
    &["subdivisions", "1", "geoname_id"],
  ),
  lookup(Field::MetroCode, &["location", "metro_code"]),
];
const COUNTRY_FIELDS: &[Lookup] = &[
  lookup(Field::Country, &["country", "iso_code"]),
  lookup(Field::CountryName, &["country", "names", "en"]),
  lookup(Field::CountryGeonameId, &["country", "geoname_id"]),
  lookup(Field::ContinentGeonameId, &["continent", "geoname_id"]),
];
const ASN_FIELDS: &[Lookup] = &[
  lookup(Field::Asn, &["autonomous_system_number"]),
  lookup(Field::AsnOrg, &["autonomous_system_organization"]),
];
const ANON_FIELDS: &[Lookup] = &[
  lookup(Field::Anon, &["is_anonymous"]),
  lookup(Field::AnonVpn, &["is_anonymous_vpn"]),
  lookup(Field::AnonHosting, &["is_hosting_provider"]),
  lookup(Field::AnonTor, &["is_tor_exit_node"]),
  lookup(Field::AnonProxy, &["is_public_proxy"]),
];
const ISP_FIELDS: &[Lookup] = &[
  lookup(Field::Isp, &["isp"]),
  Lookup {
    field: Field::ApplePrivateRelay,
    path: &["isp"],
    private_relay: true,
  },
];
const ISP_ASN_FIELDS: &[Lookup] = &[
  lookup(Field::Asn, &["autonomous_system_number"]),
  lookup(Field::AsnOrg, &["organization"]),
];

/// `GeoDbType`, in the order of its stats.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum DbType {
  City,
  Isp,
  Anon,
  Asn,
  Country,
}

impl DbType {
  fn name(self) -> &'static str {
    match self {
      Self::City => "city_db",
      Self::Isp => "isp_db",
      Self::Anon => "anon_db",
      Self::Asn => "asn_db",
      Self::Country => "country_db",
    }
  }
}

/// The stats of a database's lookups, under `maxmind.<db type>.` in the connection manager's.
struct LookupStats {
  total: Counter,
  hit: Counter,
  lookup_error: Counter,
}

/// The database files that are open, by type and path, which the configurations that name them
/// share: `DbFileProvider`.
static DB_FILES: Mutex<Option<DbFiles>> = Mutex::new(None);

type DbFiles = HashMap<(DbType, String), Weak<mmdb::Database>>;

/// `Stats::Utility::sanitizeStatsName`.
fn sanitize_stats_name(name: &str) -> String {
  let name = name.strip_suffix('.').unwrap_or(name);
  let name = name.strip_prefix('.').unwrap_or(name);
  name
    .replace("://", "_")
    .replace(":/", "_")
    .replace([':', '\0'], "_")
}

/// The open database of `db_type` at `path`, opened if no configuration has it open, with its
/// stats `maxmind.<db type>.<path>.*` defined.
fn db_file(db_type: DbType, path: &str) -> Result<Arc<mmdb::Database>, String> {
  let db = {
    let mut files = DB_FILES.lock().unwrap_or_else(|e| e.into_inner());
    let files = files.get_or_insert_with(HashMap::new);
    let key = (db_type, path.to_string());
    match files.get(&key).and_then(Weak::upgrade) {
      Some(db) => db,
      None => {
        files.retain(|_, f| f.strong_count() > 0);
        let db = mmdb::Database::open(path).map_err(|e| {
          format!(
            "Unable to open Maxmind database file {path}. Error {}",
            e.message()
          )
        })?;
        let db = Arc::new(db);
        files.insert(key, Arc::downgrade(&db));
        db
      },
    }
  };
  let prefix = format!("maxmind.{}.{}.", db_type.name(), sanitize_stats_name(path));
  // A database is read once, so it is never reloaded.
  Counter::define(&format!("{prefix}db_reload_error"));
  Counter::define(&format!("{prefix}db_reload_success"));
  if let Ok(id) = config_env::define_root_metric(Kind::Gauge, &format!("{prefix}db_build_epoch")) {
    config_env::update_metric(id, Update::Set(db.build_epoch));
  }
  Ok(db)
}

/// `GeoipProvider` with its `GeoipProviderConfig`.
struct Provider {
  /// The key of each field that is configured, which names its header.
  keys: [Option<String>; FIELD_COUNT],
  /// The keys that are configured, lowercased: the headers the filter owns.
  key_names: Vec<String>,
  city: Option<Arc<mmdb::Database>>,
  isp: Option<Arc<mmdb::Database>>,
  anon: Option<Arc<mmdb::Database>>,
  asn: Option<Arc<mmdb::Database>>,
  country: Option<Arc<mmdb::Database>>,
  stats: Vec<(DbType, LookupStats)>,
}

/// What a lookup found, by key, in the order it found them.
type Found = Vec<(String, Vec<u8>)>;

impl Provider {
  fn new(c: &MaxMindConfig, ctx: &FactoryContext) -> Result<Self, String> {
    const M: &str = "MaxMindConfig";
    for (field, path) in [
      ("CityDbPath", &c.city_db_path),
      ("AsnDbPath", &c.asn_db_path),
      ("AnonDbPath", &c.anon_db_path),
      ("IspDbPath", &c.isp_db_path),
      ("CountryDbPath", &c.country_db_path),
    ] {
      if !path.is_empty() && !path.ends_with(".mmdb") {
        return Err(invalid(
          M,
          field,
          "value does not match regex pattern \"^$|^.*\\\\.mmdb$\"",
        ));
      }
    }
    let Some(common) = &c.common_provider_config else {
      return Err(invalid(M, "CommonProviderConfig", "value is required"));
    };
    crate::deprecated::geoip_provider(common)?;
    if [
      &c.city_db_path,
      &c.isp_db_path,
      &c.anon_db_path,
      &c.asn_db_path,
      &c.country_db_path,
    ]
    .iter()
    .all(|p| p.is_empty())
    {
      return Err(
        "At least one geolocation database path needs to be configured: city_db_path, \
         isp_db_path, asn_db_path, anon_db_path or country_db_path"
          .to_string(),
      );
    }
    let open = |db_type: DbType, path: &str| {
      if path.is_empty() {
        Ok(None)
      } else {
        db_file(db_type, path).map(Some)
      }
    };
    let city = open(DbType::City, &c.city_db_path)?;
    let isp = open(DbType::Isp, &c.isp_db_path)?;
    let anon = open(DbType::Anon, &c.anon_db_path)?;
    let asn = open(DbType::Asn, &c.asn_db_path)?;
    let country = open(DbType::Country, &c.country_db_path)?;
    let mut keys: [Option<String>; FIELD_COUNT] = Default::default();
    let mut key_names = Vec::new();
    let default = common::common_geoip_provider_config::GeolocationFieldKeys::default();
    let k = common.geo_field_keys.as_ref().unwrap_or(&default);
    for (field, key) in [
      (Field::Country, &k.country),
      (Field::City, &k.city),
      (Field::Region, &k.region),
      (Field::Asn, &k.asn),
      (Field::AsnOrg, &k.asn_org),
      (Field::Anon, &k.anon),
      (Field::AnonVpn, &k.anon_vpn),
      (Field::AnonHosting, &k.anon_hosting),
      (Field::AnonTor, &k.anon_tor),
      (Field::AnonProxy, &k.anon_proxy),
      (Field::Isp, &k.isp),
      (Field::ApplePrivateRelay, &k.apple_private_relay),
      (Field::CityGeonameId, &k.city_geoname_id),
      (Field::Latitude, &k.latitude),
      (Field::Longitude, &k.longitude),
      (Field::TimeZone, &k.time_zone),
      (Field::PostalCode, &k.postal_code),
      (Field::RegionName, &k.region_name),
      (Field::RegionGeonameId, &k.region_geoname_id),
      (Field::SubregionGeonameId, &k.subregion_geoname_id),
      (Field::CountryGeonameId, &k.country_geoname_id),
      (Field::ContinentGeonameId, &k.continent_geoname_id),
      (Field::MetroCode, &k.metro_code),
      (Field::CountryName, &k.country_name),
    ] {
      if !key.is_empty() {
        keys[field as usize] = Some(key.clone());
        key_names.push(key.to_ascii_lowercase());
      }
    }
    let provider = Self {
      keys,
      key_names,
      city,
      isp,
      anon,
      asn,
      country,
      stats: [
        DbType::City,
        DbType::Isp,
        DbType::Anon,
        DbType::Asn,
        DbType::Country,
      ]
      .into_iter()
      .map(|t| {
        let c = |name: &str| ctx.counter(&format!("maxmind.{}.{name}", t.name()));
        (
          t,
          LookupStats {
            total: c("total"),
            hit: c("hit"),
            lookup_error: c("lookup_error"),
          },
        )
      })
      .collect(),
    };
    if c.city_db_path.is_empty() {
      if provider.has(CITY_FIELDS) {
        return Err("city_db_path is required for the configured geo_field_keys".to_string());
      }
      if c.country_db_path.is_empty() && provider.has(COUNTRY_FIELDS) {
        return Err(
          "country_db_path or city_db_path is required for the configured geo_field_keys"
            .to_string(),
        );
      }
    }
    Ok(provider)
  }

  fn key(&self, field: Field) -> Option<&str> {
    self.keys[field as usize].as_deref()
  }

  /// `hasConfiguredField`.
  fn has(&self, fields: &[Lookup]) -> bool {
    fields.iter().any(|f| self.key(f.field).is_some())
  }

  fn stats(&self, db_type: DbType) -> &LookupStats {
    &self.stats.iter().find(|(t, _)| *t == db_type).unwrap().1
  }

  /// `GeoipProvider::lookup`.
  fn lookup(&self, ip: IpAddr) -> Found {
    let mut found = Found::new();
    // `lookupInCountryDb`.
    if self.has(COUNTRY_FIELDS) {
      if let Some(db) = &self.country {
        self.look_up(db, DbType::Country, ip, &[COUNTRY_FIELDS], &mut found);
      }
    }
    // `lookupInCityDb`.
    let country_from_city = self.country.is_none() && self.has(COUNTRY_FIELDS);
    if self.has(CITY_FIELDS) || country_from_city {
      if let Some(db) = &self.city {
        let fields: &[&[Lookup]] = if country_from_city {
          &[CITY_FIELDS, COUNTRY_FIELDS]
        } else {
          &[CITY_FIELDS]
        };
        self.look_up(db, DbType::City, ip, fields, &mut found);
      }
    }
    // `lookupInAsnDb`.
    if self.has(ASN_FIELDS) {
      if let Some(db) = &self.asn {
        self.look_up(db, DbType::Asn, ip, &[ASN_FIELDS], &mut found);
      }
    }
    // `lookupInAnonDb`.
    if self.has(ANON_FIELDS) {
      if let Some(db) = &self.anon {
        self.look_up(db, DbType::Anon, ip, &[ANON_FIELDS], &mut found);
      }
    }
    // `lookupInIspDb`.
    let asn_from_isp = self.asn.is_none() && self.has(ISP_ASN_FIELDS);
    if self.has(ISP_FIELDS) || asn_from_isp {
      if let Some(db) = &self.isp {
        let fields: &[&[Lookup]] = if asn_from_isp {
          &[ISP_FIELDS, ISP_ASN_FIELDS]
        } else {
          &[ISP_FIELDS]
        };
        self.look_up(db, DbType::Isp, ip, fields, &mut found);
      }
    }
    found
  }

  /// One database's lookup. The city database's counts an error when it has no entry for the
  /// address; the others count one when the entry does not decode.
  fn look_up(
    &self,
    db: &mmdb::Database,
    db_type: DbType,
    ip: IpAddr,
    fields: &[&[Lookup]],
    found: &mut Found,
  ) {
    let city = db_type == DbType::City;
    let stats = self.stats(db_type);
    let before = found.len();
    match db.lookup(ip) {
      Ok(Some(entry)) if db.entry_is_valid(entry) => {
        for fields in fields {
          self.populate(db, entry, fields, found);
        }
        if found.len() > before {
          stats.hit.inc();
        }
      },
      Ok(Some(_)) if !city => stats.lookup_error.inc(),
      Ok(Some(_)) => {},
      _ if city => stats.lookup_error.inc(),
      _ => {},
    }
    stats.total.inc();
  }

  /// `populateGeoLookupResults`.
  fn populate(&self, db: &mmdb::Database, entry: usize, fields: &[Lookup], found: &mut Found) {
    for f in fields {
      let Some(key) = self.key(f.field) else {
        continue;
      };
      let value = value(db.get(entry, f.path));
      if f.private_relay {
        let relay = value.as_deref() == Some(b"iCloud Private Relay".as_slice());
        let relay = if relay { "true" } else { "false" }.as_bytes().to_vec();
        match found.iter_mut().find(|(k, _)| k == key) {
          Some((_, v)) => *v = relay,
          None => found.push((key.to_string(), relay)),
        }
      } else if let Some(value) = value.filter(|v| !v.is_empty()) {
        if !found.iter().any(|(k, _)| k == key) {
          found.push((key.to_string(), value));
        }
      }
    }
  }
}

/// `lookupValue`: a string, a positive unsigned number, a boolean or a double with 4 decimals.
fn value(v: Option<mmdb::Value>) -> Option<Vec<u8>> {
  let text = match v? {
    mmdb::Value::String(s) => return Some(s.to_vec()),
    mmdb::Value::U32(n) if n > 0 => n.to_string(),
    mmdb::Value::U16(n) if n > 0 => n.to_string(),
    mmdb::Value::Bool(b) => b.to_string(),
    mmdb::Value::Double(d) if d.is_nan() => "nan".to_string(),
    mmdb::Value::Double(d) => format!("{d:.4}"),
    _ => return None,
  };
  Some(text.into_bytes())
}

/// `GeoipFilterConfig`.
struct Config {
  ip_address_header: Option<Vec<u8>>,
  /// `xff_num_trusted_hops` of `xff_config`, when it is more than 0.
  xff_hops: u32,
  provider: Provider,
  total: Counter,
  skipped: Counter,
}

struct Filter(Arc<Config>);

impl HttpFilter for Filter {
  fn on_request_headers(
    &mut self,
    cb: &mut dyn FilterCallbacks,
    _end_stream: bool,
  ) -> HeadersStatus {
    let c = &*self.0;
    let remote = cb.stream_info().and_then(|i| i.remote).map(|a| a.ip());
    let Some(h) = cb.headers_mut(HeaderKind::RequestHeaders) else {
      return HeadersStatus::Continue;
    };
    // The headers are the filter's to write: what a client sent in them does not go on.
    for name in &c.provider.key_names {
      h.remove(name.as_bytes());
    }
    let mut ip = match &c.ip_address_header {
      Some(name) => h.get(name).and_then(|v| {
        std::str::from_utf8(v)
          .ok()
          .and_then(|v| v.parse::<IpAddr>().ok())
      }),
      None if c.xff_hops > 0 => crate::request_headers::last_address_from_xff(h, c.xff_hops).0,
      None => None,
    };
    if ip.is_none() {
      ip = remote;
    }
    let Some(ip) = ip else {
      c.skipped.inc();
      c.total.inc();
      return HeadersStatus::Continue;
    };
    for (key, value) in c.provider.lookup(ip) {
      if !value.is_empty() {
        h.set(key.to_ascii_lowercase().as_bytes(), &value);
      }
    }
    c.total.inc();
    HeadersStatus::Continue
  }
}

struct Factory(Arc<Config>);

impl HttpFilterFactory for Factory {
  fn create(&self) -> Box<dyn HttpFilter> {
    Box::new(Filter(self.0.clone()))
  }
}

pub fn new_factory(
  ctx: &FactoryContext,
  config: &[u8],
) -> Result<Box<dyn HttpFilterFactory>, String> {
  const M: &str = "Geoip";
  let c = Geoip::decode(config).map_err(|e| e.to_string())?;
  if c
    .custom_header_config
    .as_ref()
    .is_some_and(|h| h.header_name.is_empty())
  {
    return Err(format!(
      "Proto constraint validation failed ({M}ValidationError.CustomHeaderConfig: embedded \
       message failed validation | caused by CustomHeaderConfigValidationError.HeaderName: value \
       length must be at least 1 characters)"
    ));
  }
  let Some(provider) = &c.provider else {
    return Err(invalid(M, "Provider", "value is required"));
  };
  if c.xff_config.is_some() && c.custom_header_config.is_some() {
    return Err(
      "Only one of xff_config or custom_header_config can be set in the geoip filter configuration"
        .to_string(),
    );
  }
  let maxmind = match &provider.typed_config {
    Some(any) if any.type_url == MAXMIND_TYPE_URL => {
      MaxMindConfig::decode(&any.value[..]).map_err(|e| e.to_string())?
    },
    Some(any) => {
      return Err(format!(
        "Didn't find a registered implementation for '{}' with type URL: '{}'",
        provider.name,
        any.type_url.rsplit('/').next().unwrap_or_default()
      ))
    },
    None => {
      return Err(format!(
        "Didn't find a registered implementation for name: '{}'",
        provider.name
      ))
    },
  };
  let provider = Provider::new(&maxmind, ctx)?;
  Ok(Box::new(Factory(Arc::new(Config {
    ip_address_header: c
      .custom_header_config
      .map(|h| h.header_name.to_ascii_lowercase().into_bytes()),
    xff_hops: c.xff_config.map_or(0, |x| x.xff_num_trusted_hops),
    provider,
    total: ctx.counter("geoip.total"),
    skipped: ctx.counter("geoip.skipped"),
  }))))
}

#[cfg(test)]
mod tests;
