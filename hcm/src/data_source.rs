//! `Config::DataSource::read`.

use envoy_types::pb::envoy::config::core::v3::data_source::Specifier;
use envoy_types::pb::envoy::config::core::v3::DataSource;

/// The data, read once. `max_size` limits a file, 0 for no limit.
pub fn read(source: &DataSource, allow_empty: bool, max_size: u64) -> Result<Vec<u8>, String> {
  let data = match &source.specifier {
    Some(Specifier::Filename(path)) => return read_file(path, allow_empty, max_size),
    Some(Specifier::InlineBytes(b)) => b.clone(),
    Some(Specifier::InlineString(s)) => s.clone().into_bytes(),
    Some(Specifier::EnvironmentVariable(name)) => std::env::var_os(name)
      .ok_or_else(|| format!("Environment variable doesn't exist: {name}"))?
      .into_encoded_bytes(),
    None if allow_empty => Vec::new(),
    _ => return Err("Unexpected DataSource::specifier_case(): 0".to_string()),
  };
  if !allow_empty && data.is_empty() {
    return Err("DataSource cannot be empty".to_string());
  }
  Ok(data)
}

pub(crate) fn read_file(path: &str, allow_empty: bool, max_size: u64) -> Result<Vec<u8>, String> {
  // A fuzz target's configurations come from its input, which names no file to read.
  if cfg!(fuzzing) {
    return Err(format!("unable to read file: {path}"));
  }
  if max_size > 0 {
    let meta = std::fs::metadata(path).map_err(|_| format!("file {path} does not exist"))?;
    if meta.len() > max_size {
      return Err(format!(
        "file {path} size is {} bytes; maximum is {max_size}",
        meta.len()
      ));
    }
  }
  if illegal_path(path) {
    return Err(format!("Invalid path: {path}"));
  }
  let data = std::fs::read(path).map_err(|_| format!("unable to read file: {path}"))?;
  if !allow_empty && data.is_empty() {
    return Err(format!("file {path} is empty"));
  }
  Ok(data)
}

/// `Filesystem::InstanceImplPosix::illegalPath`.
fn illegal_path(path: &str) -> bool {
  if path.starts_with("/dev/fd/")
    || path == "/proc/self/mountinfo"
    || path == "/proc/self/cgroup"
    || path.starts_with("/sys/fs/cgroup/")
  {
    return false;
  }
  let Ok(canonical) = std::fs::canonicalize(path) else {
    return true;
  };
  let c = canonical.to_string_lossy();
  let under = |dir: &str| c == dir || c.starts_with(&format!("{dir}/"));
  (under("/dev") || under("/sys") || under("/proc"))
    && !(cfg!(target_os = "linux") && under("/dev/shm"))
}

#[cfg(test)]
mod tests {
  use super::*;

  fn source(s: Specifier) -> DataSource {
    let mut d = DataSource::default();
    d.specifier = Some(s);
    d
  }

  #[test]
  fn inline_and_environment() {
    let inline = source(Specifier::InlineString("hi".to_string()));
    assert_eq!(read(&inline, false, 0).unwrap(), b"hi");
    let bytes = source(Specifier::InlineBytes(b"\x00b".to_vec()));
    assert_eq!(read(&bytes, false, 0).unwrap(), b"\x00b");
    let empty = source(Specifier::InlineString(String::new()));
    assert_eq!(read(&empty, true, 0).unwrap(), b"");
    assert_eq!(
      read(&empty, false, 0).unwrap_err(),
      "DataSource cannot be empty"
    );
    assert_eq!(read(&DataSource::default(), true, 0).unwrap(), b"");
    assert!(read(&DataSource::default(), false, 0).is_err());
    let path = source(Specifier::EnvironmentVariable("PATH".to_string()));
    assert!(!read(&path, false, 0).unwrap().is_empty());
    let unset = source(Specifier::EnvironmentVariable(
      "HCM_V2_UNSET_VARIABLE".to_string(),
    ));
    assert_eq!(
      read(&unset, true, 0).unwrap_err(),
      "Environment variable doesn't exist: HCM_V2_UNSET_VARIABLE"
    );
  }

  #[test]
  fn files() {
    let dir = std::env::temp_dir().join(format!("hcm_v2_data_source_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("body");
    std::fs::write(&file, b"from a file").unwrap();
    let empty = dir.join("empty");
    std::fs::write(&empty, b"").unwrap();
    let name = |p: &std::path::Path| p.to_str().unwrap().to_string();
    let f = source(Specifier::Filename(name(&file)));
    assert_eq!(read(&f, false, 0).unwrap(), b"from a file");
    assert_eq!(read(&f, false, 100).unwrap(), b"from a file");
    assert_eq!(
      read(&f, false, 4).unwrap_err(),
      format!("file {} size is 11 bytes; maximum is 4", name(&file))
    );
    let e = source(Specifier::Filename(name(&empty)));
    assert_eq!(read(&e, true, 0).unwrap(), b"");
    assert_eq!(
      read(&e, false, 0).unwrap_err(),
      format!("file {} is empty", name(&empty))
    );
    let missing = name(&dir.join("missing"));
    let m = source(Specifier::Filename(missing.clone()));
    assert_eq!(
      read(&m, true, 0).unwrap_err(),
      format!("Invalid path: {missing}")
    );
    assert_eq!(
      read(&m, true, 10).unwrap_err(),
      format!("file {missing} does not exist")
    );
    std::fs::remove_dir_all(&dir).unwrap();
    if cfg!(target_os = "linux") {
      let proc = source(Specifier::Filename("/proc/self/status".to_string()));
      assert_eq!(
        read(&proc, true, 0).unwrap_err(),
        "Invalid path: /proc/self/status"
      );
    }
  }
}
