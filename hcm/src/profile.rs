//! A sampling profile of the whole process, for finding where Envoy spends its time with the
//! module loaded. Built only with the `profile` feature, which Envoy's own build does not use.
//!
//! With `HCM_PPROF=<file>[,<seconds>[,<thread>]]` the process is sampled from the first
//! configuration for `seconds` (20 by default), and the functions that the threads whose name
//! contains `thread` (`worker` by default) ran, by what they ran themselves and with what they
//! called, are written to `file`, and their stacks, root first, to `file.folded`.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::Once;
use std::time::Duration;

pub fn start() {
  static ONCE: Once = Once::new();
  ONCE.call_once(|| {
    let Ok(spec) = std::env::var("HCM_PPROF") else {
      return;
    };
    let mut parts = spec.split(',');
    let file = parts.next().unwrap_or("hcm.pprof.txt").to_string();
    let secs = parts.next().and_then(|s| s.parse().ok()).unwrap_or(20);
    let thread = parts.next().unwrap_or("worker").to_string();
    let Ok(guard) = pprof::ProfilerGuardBuilder::default()
      .frequency(1000)
      .blocklist(&["libgcc", "pthread", "vdso"])
      .build()
    else {
      return;
    };
    std::thread::spawn(move || {
      std::thread::sleep(Duration::from_secs(secs));
      let Ok(report) = guard.report().build() else {
        return;
      };
      let mut own: HashMap<String, isize> = HashMap::new();
      let mut inclusive: HashMap<String, isize> = HashMap::new();
      let mut callers: HashMap<(String, String), isize> = HashMap::new();
      let mut total = 0;
      let mut folded = String::new();
      for (frames, count) in &report.data {
        if !frames.thread_name.contains(&thread) {
          continue;
        }
        total += count;
        let names: Vec<String> = frames
          .frames
          .iter()
          .flat_map(|f| f.iter())
          .map(|s| {
            let file = s.filename();
            let file = file.rsplit('/').next().unwrap_or("");
            format!("{} @{file}:{}", s.name(), s.lineno())
          })
          .collect();
        let stack: Vec<&str> = names
          .iter()
          .rev()
          .map(|n| n.split(" @").next().unwrap_or(n))
          .collect();
        let _ = writeln!(folded, "{} {count}", stack.join(";"));
        if let Some(leaf) = names.first() {
          *own.entry(leaf.clone()).or_default() += count;
          let caller = names
            .iter()
            .skip(1)
            .find(|n| n.contains("hcm_v2") || n.contains("Envoy"))
            .map_or("?", |n| n.as_str());
          *callers
            .entry((leaf.clone(), caller.to_string()))
            .or_default() += count;
        }
        let mut seen: Vec<&str> = Vec::new();
        for n in &names {
          let function = n.split(" @").next().unwrap_or(n);
          if !seen.contains(&function) {
            seen.push(function);
            *inclusive.entry(function.to_string()).or_default() += count;
          }
        }
      }
      let mut out = String::new();
      for (title, table) in [("self", own), ("inclusive", inclusive)] {
        let mut rows: Vec<_> = table.into_iter().collect();
        rows.sort_by_key(|r| std::cmp::Reverse(r.1));
        let _ = writeln!(out, "-- {title} ({total} samples)");
        for (name, n) in rows.into_iter().take(130) {
          let _ = writeln!(
            out,
            "{:5.1}% {}",
            100.0 * n as f64 / total.max(1) as f64,
            name.chars().take(160).collect::<String>()
          );
        }
      }
      let mut top: Vec<_> = callers.into_iter().collect();
      top.sort_by_key(|r| std::cmp::Reverse(r.1));
      let _ = writeln!(out, "-- callers of the functions that ran themselves");
      for ((leaf, caller), n) in top.into_iter().take(40) {
        let _ = writeln!(
          out,
          "{:5.1}% {} <- {}",
          100.0 * n as f64 / total.max(1) as f64,
          leaf.chars().take(60).collect::<String>(),
          caller.chars().take(110).collect::<String>()
        );
      }
      let _ = std::fs::write(format!("{file}.folded"), folded);
      let _ = std::fs::write(file, out);
    });
  });
}
