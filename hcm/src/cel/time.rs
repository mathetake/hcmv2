//! CEL's durations and timestamps: reading them from text and taking them apart.

use super::value::{Error, Nanos, Value};

pub const SECOND: Nanos = 1_000_000_000;
const MINUTE: Nanos = 60 * SECOND;
const HOUR: Nanos = 60 * MINUTE;
const DAY: Nanos = 24 * HOUR;
/// The longest duration: 10000 years of seconds, as `google.protobuf.Duration` bounds it.
const MAX_DURATION: Nanos = 315_576_000_000 * SECOND;

/// A part of a timestamp or of a duration, which a function such as `getHours` gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
  FullYear,
  /// From 0.
  Month,
  /// From 0.
  DayOfYear,
  /// From 0.
  DayOfMonth,
  /// From 1.
  Date,
  /// From 0, which is Sunday.
  DayOfWeek,
  Hours,
  Minutes,
  Seconds,
  Milliseconds,
}

impl Part {
  pub fn named(function: &str) -> Option<Self> {
    Some(match function {
      "getFullYear" => Self::FullYear,
      "getMonth" => Self::Month,
      "getDayOfYear" => Self::DayOfYear,
      "getDayOfMonth" => Self::DayOfMonth,
      "getDate" => Self::Date,
      "getDayOfWeek" => Self::DayOfWeek,
      "getHours" => Self::Hours,
      "getMinutes" => Self::Minutes,
      "getSeconds" => Self::Seconds,
      "getMilliseconds" => Self::Milliseconds,
      _ => return None,
    })
  }
}

/// The value of a duration that arithmetic gave.
pub fn duration<'a>(ns: Nanos) -> Value<'a> {
  Value::Duration(ns)
}

/// The value of a timestamp that arithmetic or a conversion gave.
pub fn timestamp<'a>(ns: Nanos) -> Value<'a> {
  Value::Timestamp(ns)
}

/// A duration as `duration()` reads one, which is within the bounds of a duration.
pub fn parse_duration(text: &str) -> Option<Nanos> {
  absl_parse_duration(text).filter(|d| (-MAX_DURATION ..= MAX_DURATION).contains(d))
}

/// `absl::ParseDuration`: a sign, then `0` or numbers that each have a unit, such as `1h30m` and
/// `-1.5s`.
fn absl_parse_duration(text: &str) -> Option<Nanos> {
  let (negative, mut rest) = match text.strip_prefix(['+', '-']) {
    Some(rest) => (text.starts_with('-'), rest),
    None => (false, text),
  };
  if rest == "0" {
    return Some(0);
  }
  if rest.is_empty() {
    return None;
  }
  let mut total: Nanos = 0;
  while !rest.is_empty() {
    let digits = |s: &str| s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let whole_len = digits(rest);
    let (whole, after) = rest.split_at(whole_len);
    let (fraction, after) = match after.strip_prefix('.') {
      Some(after) => after.split_at(digits(after)),
      None => ("", after),
    };
    if whole.is_empty() && fraction.is_empty() {
      return None;
    }
    let (unit, after) = [
      ("ns", 1),
      ("us", 1_000),
      ("ms", 1_000_000),
      ("s", SECOND),
      ("m", MINUTE),
      ("h", HOUR),
    ]
    .iter()
    .find_map(|(name, unit)| Some((*unit, after.strip_prefix(name)?)))?;
    let whole: Nanos = if whole.is_empty() {
      0
    } else {
      whole.parse().ok()?
    };
    total = total.checked_add(whole.checked_mul(unit)?)?;
    // The digits of the fraction, each worth a tenth of the one before it.
    let mut scale = unit;
    for digit in fraction.bytes() {
      scale /= 10;
      total += Nanos::from(digit - b'0') * scale;
    }
    rest = after;
  }
  Some(if negative { -total } else { total })
}

/// The days from the epoch to a date of the proleptic Gregorian calendar.
pub(crate) fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
  let y = if month <= 2 { year - 1 } else { year };
  let era = y.div_euclid(400);
  let yoe = y.rem_euclid(400);
  let doy = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
  let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  era * 146_097 + doe - 719_468
}

/// The date, as (year, month from 1, day from 1), of the days from the epoch.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
  let z = days + 719_468;
  let era = z.div_euclid(146_097);
  let doe = z.rem_euclid(146_097);
  let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
  let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
  let mp = (5 * doy + 2) / 153;
  let day = doy - (153 * mp + 2) / 5 + 1;
  let month = if mp < 10 { mp + 3 } else { mp - 9 };
  let year = yoe + era * 400 + i64::from(month <= 2);
  (year, month, day)
}

fn days_in_month(year: i64, month: i64) -> i64 {
  match month {
    2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
    2 => 28,
    4 | 6 | 9 | 11 => 30,
    _ => 31,
  }
}

/// The number that `text` is, if it is one or two digits.
fn two_digits(text: &str) -> Option<i64> {
  ((1 ..= 2).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_digit()))
    .then(|| text.parse().ok())
    .flatten()
}

/// A zone as `+hh:mm` gives it, in nanoseconds east of UTC. The minutes and their colon may be
/// left out, and seconds may follow.
fn offset(zone: &str) -> Option<Nanos> {
  let sign = match zone.as_bytes().first()? {
    b'+' => 1,
    b'-' => -1,
    _ => return None,
  };
  let digits: String = zone[1 ..].split(':').collect();
  let colons = zone.matches(':').count();
  let well_formed = match (digits.len(), colons) {
    (2, 0) | (4, 0 | 1) | (6, 0 | 2) => zone[1 ..].split(':').all(|part| part.len() % 2 == 0),
    _ => false,
  };
  if !well_formed || !digits.bytes().all(|b| b.is_ascii_digit()) {
    return None;
  }
  let field = |at: usize| {
    digits
      .get(at .. at + 2)
      .map_or(Some(0), |d| d.parse::<i64>().ok())
  };
  let (hours, minutes, seconds) = (field(0)?, field(2)?, field(4)?);
  if hours > 23 || minutes > 59 || seconds > 59 {
    return None;
  }
  Some(sign * Nanos::from(hours * 3600 + minutes * 60 + seconds) * SECOND)
}

/// A timestamp of RFC 3339, such as `2024-02-29T12:34:56.789Z`, as `absl::ParseTime` reads
/// one: the year has any number of digits, and the other fields one or two.
pub fn parse_timestamp(text: &str) -> Option<Nanos> {
  let text = text.trim_matches(|c: char| c.is_ascii_whitespace());
  let (date, rest) = text.split_once(['T', 't'])?;
  let (negative, date) = match date.strip_prefix('-') {
    Some(date) => (true, date),
    None => (false, date),
  };
  let mut parts = date.splitn(3, '-');
  let year = parts.next()?;
  if year.is_empty() || year.len() > 9 || !year.bytes().all(|b| b.is_ascii_digit()) {
    return None;
  }
  let year: i64 = year.parse().ok()?;
  let year = if negative { -year } else { year };
  let month = two_digits(parts.next()?)?;
  let day = two_digits(parts.next()?)?;
  if !(1 ..= 12).contains(&month) || !(1 ..= days_in_month(year, month)).contains(&day) {
    return None;
  }
  let zone_at = rest.find(['Z', 'z', '+', '-'])?;
  let (clock, zone) = rest.split_at(zone_at);
  let zone = match zone {
    "Z" | "z" => 0,
    zone => offset(zone)?,
  };
  let (clock, fraction) = match clock.split_once('.') {
    Some((clock, fraction)) => (clock, Some(fraction)),
    None => (clock, None),
  };
  let mut parts = clock.splitn(3, ':');
  let hours = two_digits(parts.next()?)?;
  let minutes = two_digits(parts.next()?)?;
  let seconds = two_digits(parts.next()?)?;
  if hours > 23 || minutes > 59 || seconds > 60 {
    return None;
  }
  let fraction = fraction.unwrap_or("0");
  if fraction.is_empty() || !fraction.bytes().all(|b| b.is_ascii_digit()) {
    return None;
  }
  let mut nanos: Nanos = 0;
  let mut scale = SECOND;
  for digit in fraction.bytes().take(9) {
    scale /= 10;
    nanos += Nanos::from(digit - b'0') * scale;
  }
  let days = Nanos::from(days_from_civil(year, month, day));
  let clock = Nanos::from(hours * 3600 + minutes * 60 + seconds) * SECOND;
  Some(days * DAY + clock + nanos - zone)
}

/// A part of a timestamp in a zone, which is UTC unless one is given.
pub fn of_timestamp<'a>(part: Part, t: Nanos, zone: Option<&str>) -> Value<'a> {
  let east = match zone {
    None | Some("" | "UTC" | "GMT" | "Etc/UTC" | "Etc/GMT" | "Zulu" | "UCT" | "Universal") => 0,
    // `hh:mm` east of UTC, which is read as the duration `hhhmmm`. A zone by its name would
    // need the zones' rules, which the module does not carry.
    Some(zone) if zone.contains(':') => {
      match absl_parse_duration(&format!("{}m", zone.replace(':', "h"))) {
        Some(east) => east,
        None => return Value::Error(Error::Invalid),
      }
    },
    Some(_) => return Value::Error(Error::Invalid),
  };
  let local = t + east;
  let days = local.div_euclid(DAY) as i64;
  let in_day = local.rem_euclid(DAY);
  let (year, month, day) = civil_from_days(days);
  Value::Int(match part {
    Part::FullYear => year,
    Part::Month => month - 1,
    Part::DayOfYear => days - days_from_civil(year, 1, 1),
    Part::DayOfMonth => day - 1,
    Part::Date => day,
    // The epoch was a Thursday.
    Part::DayOfWeek => (days + 4).rem_euclid(7),
    Part::Hours => (in_day / HOUR) as i64,
    Part::Minutes => (in_day % HOUR / MINUTE) as i64,
    Part::Seconds => (in_day % MINUTE / SECOND) as i64,
    Part::Milliseconds => (in_day % SECOND / 1_000_000) as i64,
  })
}

/// A duration in a unit, or the milliseconds beyond its seconds.
pub fn of_duration<'a>(part: Part, d: Nanos) -> Value<'a> {
  Value::Int(match part {
    Part::Hours => (d / HOUR) as i64,
    Part::Minutes => (d / MINUTE) as i64,
    Part::Seconds => (d / SECOND) as i64,
    Part::Milliseconds => (d / 1_000_000 % 1000) as i64,
    _ => return Value::Error(Error::NoSuchOverload),
  })
}

/// `EncodeDurationToJson`: the seconds, with 3, 6 or 9 digits of a fraction if there is one.
pub fn format_duration(d: Nanos) -> String {
  let sign = if d < 0 { "-" } else { "" };
  let (seconds, nanos) = (d.abs() / SECOND, d.abs() % SECOND);
  format!("{sign}{seconds}{}s", fraction(nanos))
}

/// The fraction of a second that `nanos` is, as JSON writes it.
fn fraction(nanos: Nanos) -> String {
  if nanos == 0 {
    String::new()
  } else if nanos % 1_000_000 == 0 {
    format!(".{:03}", nanos / 1_000_000)
  } else if nanos % 1_000 == 0 {
    format!(".{:06}", nanos / 1_000)
  } else {
    format!(".{nanos:09}")
  }
}

/// `EncodeTimestampToJson`: the timestamp of RFC 3339 in UTC.
pub fn format_timestamp(t: Nanos) -> String {
  timestamp_text(t, fraction)
}

/// The timestamp as `%Y-%m-%d%ET%H:%M:%E*SZ` writes it, which is as `format_timestamp` does
/// but with the fewest digits of the fraction.
pub fn debug_timestamp(t: Nanos) -> String {
  timestamp_text(t, |nanos| {
    if nanos == 0 {
      String::new()
    } else {
      format!(".{nanos:09}").trim_end_matches('0').to_string()
    }
  })
}

fn timestamp_text(t: Nanos, fraction: fn(Nanos) -> String) -> String {
  let days = t.div_euclid(DAY) as i64;
  let in_day = t.rem_euclid(DAY);
  let (year, month, day) = civil_from_days(days);
  format!(
    "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}{}Z",
    in_day / HOUR,
    in_day % HOUR / MINUTE,
    in_day % MINUTE / SECOND,
    fraction(in_day % SECOND)
  )
}
