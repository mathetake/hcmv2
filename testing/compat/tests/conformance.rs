//! Runs the conformance suites that others wrote against both HTTP connection managers, each with
//! its route configuration, the router and nothing else, and says what each fails.
//!
//! `H2SPEC` is the h2spec binary and `HTTP11PROBE` that of Http11Probe's command line. A test
//! fails when HCM v2 fails what the HTTP connection manager passes, but for the names in
//! `CONFORMANCE_ALLOW`, which commas part. `CONFORMANCE_ONLY` names the sections of h2spec or the
//! tests of Http11Probe to run in place of all, with commas between them too.

use hcm_v2_compat::{module_dir, Additions, Backend, Envoy, Hcm};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

const ROUTES: &str = "route_config:
  virtual_hosts:
  - name: all
    domains: [\"*\"]
    routes:
    - match: {prefix: \"/\"}
      route: {cluster: backend}";

/// Envoy with both listeners, whose HCMs have the fields `hcm` too, or nothing without
/// `ENVOY_BIN` and `tool`, the variable that names a suite's binary.
fn start(tool: &str, hcm: &str) -> Option<(Envoy, Backend, PathBuf)> {
  let envoy_bin = std::env::var_os("ENVOY_BIN").map(PathBuf::from)?;
  let tool = std::env::var_os(tool).map(PathBuf::from)?;
  let backend = Backend::plain();
  let additions = Additions {
    routes: ROUTES,
    hcm,
    plain: true,
    ..Default::default()
  };
  let envoy = Envoy::start_with(&envoy_bin, &module_dir(), &backend, additions);
  Some((envoy, backend, tool))
}

/// What `CONFORMANCE_ONLY` names.
fn only() -> Vec<String> {
  std::env::var("CONFORMANCE_ONLY")
    .unwrap_or_default()
    .split(',')
    .filter(|name| !name.is_empty())
    .map(|name| name.trim().to_string())
    .collect()
}

/// A file of this name in a directory of this process's own.
fn scratch(name: &str) -> PathBuf {
  let dir = std::env::temp_dir().join(format!("hcm_v2_conformance_{}", std::process::id()));
  std::fs::create_dir_all(&dir).unwrap();
  dir.join(name)
}

/// Prints what each side fails of `v1` and `v2`, each a test's name and what the suite said of
/// it when it is not passed, and panics if HCM v2 fails what the HCM passes.
fn compare(
  suite: &str,
  v1: &BTreeMap<String, Option<String>>,
  v2: &BTreeMap<String, Option<String>>,
) {
  let failed = |side: &BTreeMap<String, Option<String>>| side.values().flatten().count();
  println!(
    "{suite}: {} tests; the HCM fails {}, HCM v2 fails {}",
    v2.len(),
    failed(v1),
    failed(v2)
  );
  let allowed = std::env::var("CONFORMANCE_ALLOW").unwrap_or_default();
  let allowed: Vec<&str> = allowed.split(',').map(str::trim).collect();
  let mut worse = Vec::new();
  for (name, said) in v2 {
    let before = v1.get(name).cloned().flatten();
    let line = match (&before, said) {
      (None, None) => continue,
      (Some(_), None) => format!("  v1 only  {name}: {}", before.unwrap()),
      (Some(a), Some(b)) if a == b => format!("  both     {name}: {b}"),
      (Some(a), Some(b)) => format!("  both     {name}: v1 {a} | v2 {b}"),
      (None, Some(b)) => {
        if !allowed.contains(&name.split(' ').next().unwrap_or("")) {
          worse.push(name.clone());
        }
        format!("  v2 only  {name}: {b}")
      },
    };
    println!("{line}");
  }
  assert!(worse.is_empty(), "HCM v2 alone fails {worse:?}");
}

/// What h2spec's JUnit report says: each case by its section and name, with its failure.
fn h2spec_report(xml: &str) -> BTreeMap<String, Option<String>> {
  let attr = |text: &str, name: &str| {
    let at = text.find(&format!("{name}=\""))? + name.len() + 2;
    let end = text[at ..].find('"')?;
    Some(unescape(&text[at .. at + end]))
  };
  let mut cases = BTreeMap::new();
  for case in xml.split("<testcase ").skip(1) {
    let head = &case[.. case.find('>').unwrap_or(case.len())];
    let name = format!(
      "{} {}",
      attr(head, "package").unwrap_or_default(),
      attr(head, "classname").unwrap_or_default()
    );
    let body = case.split("</testcase>").next().unwrap_or("");
    let said = if body.contains("<failure") || body.contains("<error") {
      let text = body
        .split("<failure")
        .nth(1)
        .or(body.split("<error").nth(1))
        .unwrap_or("");
      let text = text.split_once('>').map_or("", |(_, t)| t);
      let text = text.split("</").next().unwrap_or("");
      Some(
        unescape(text)
          .split_whitespace()
          .collect::<Vec<_>>()
          .join(" "),
      )
    } else if body.contains("<skipped") {
      Some("skipped".to_string())
    } else {
      None
    };
    // A section's cases can share a name.
    let mut key = name.clone();
    let mut n = 1;
    while cases.contains_key(&key) {
      n += 1;
      key = format!("{name} #{n}");
    }
    cases.insert(key, said);
  }
  cases
}

fn unescape(text: &str) -> String {
  text
    .replace("&#34;", "\"")
    .replace("&#39;", "'")
    .replace("&quot;", "\"")
    .replace("&apos;", "'")
    .replace("&lt;", "<")
    .replace("&gt;", ">")
    .replace("&#xA;", " ")
    .replace("&amp;", "&")
}

#[test]
#[ignore]
fn h2spec() {
  // A listener that takes either protocol answers what is no HTTP/2 preface as HTTP/1.1.
  let Some((envoy, _backend, tool)) = start("H2SPEC", "codec_type: HTTP2") else {
    eprintln!("ENVOY_BIN or H2SPEC not set; skipping");
    return;
  };
  let run = |hcm: Hcm, name: &str| {
    let report = scratch(&format!("h2spec-{name}.xml"));
    let mut command = Command::new(&tool);
    command
      .args(["-h", "127.0.0.1", "-p", &envoy.port(hcm).to_string()])
      // The cases of flow control want a body of some bytes.
      .args(["-P", "/echo", "-j"])
      .arg(&report);
    if std::env::var_os("H2SPEC_STRICT").is_some() {
      command.arg("--strict");
    }
    command.args(only());
    let output = command.output().unwrap();
    if std::env::var_os("CONFORMANCE_VERBOSE").is_some() {
      println!("--- {name}\n{}", String::from_utf8_lossy(&output.stdout));
    }
    h2spec_report(&std::fs::read_to_string(&report).unwrap_or_default())
  };
  let (v1, v2) = (run(Hcm::V1, "v1"), run(Hcm::V2, "v2"));
  assert!(!v2.is_empty(), "h2spec reported nothing");
  compare("h2spec", &v1, &v2);
}

/// What Http11Probe's JSON report says: each test by its ID, with its verdict when that is not a
/// pass, the status it got and what the test wants.
fn probe_report(json: &str) -> BTreeMap<String, Option<String>> {
  let field = |line: &str, name: &str| -> Option<String> {
    let rest = line.trim().strip_prefix(&format!("\"{name}\": "))?;
    Some(rest.trim_end_matches(',').trim_matches('"').to_string())
  };
  let mut cases = BTreeMap::new();
  let mut current: Option<(String, BTreeMap<&str, String>)> = None;
  let mut finish = |current: Option<(String, BTreeMap<&str, String>)>| {
    let Some((id, fields)) = current else {
      return;
    };
    let get = |name: &str| fields.get(name).cloned().unwrap_or_else(|| "-".to_string());
    let verdict = get("verdict");
    // What `CONFORMANCE_ONLY` leaves out.
    if verdict == "Skip" {
      return;
    }
    let said = (verdict != "Pass").then(|| {
      format!(
        "{verdict} (got {}, {}; wants {}{})",
        get("statusCode"),
        get("connectionState"),
        get("expected"),
        fields
          .get("error")
          .map(|e| format!("; {e}"))
          .unwrap_or_default()
      )
    });
    cases.insert(id, said);
  };
  for line in json.lines() {
    if let Some(id) = field(line, "id") {
      finish(current.take());
      current = Some((id, BTreeMap::new()));
      continue;
    }
    let Some((_, fields)) = current.as_mut() else {
      continue;
    };
    for name in [
      "verdict",
      "statusCode",
      "connectionState",
      "expected",
      "error",
    ] {
      if let Some(value) = field(line, name) {
        fields.insert(name, value);
      }
    }
  }
  finish(current.take());
  cases
}

#[test]
#[ignore]
fn http11probe() {
  let Some((envoy, _backend, tool)) = start("HTTP11PROBE", "") else {
    eprintln!("ENVOY_BIN or HTTP11PROBE not set; skipping");
    return;
  };
  let run = |hcm: Hcm, name: &str| {
    let report = scratch(&format!("http11probe-{name}.json"));
    let output = Command::new(&tool)
      .args(only().iter().flat_map(|test| ["--test", test]))
      .args([
        "--host",
        "127.0.0.1",
        "--port",
        &envoy.port(hcm).to_string(),
        "--output",
      ])
      .arg(&report)
      .current_dir(tool.parent().unwrap_or(Path::new(".")))
      .output()
      .unwrap();
    if std::env::var_os("CONFORMANCE_VERBOSE").is_some() {
      println!("--- {name}\n{}", String::from_utf8_lossy(&output.stdout));
    }
    println!("reports: {}", report.display());
    probe_report(&std::fs::read_to_string(&report).unwrap_or_default())
  };
  let (v1, v2) = (run(Hcm::V1, "v1"), run(Hcm::V2, "v2"));
  assert!(!v2.is_empty(), "Http11Probe reported nothing");
  compare("Http11Probe", &v1, &v2);
}
