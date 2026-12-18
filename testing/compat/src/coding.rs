//! Decoding of compressed bodies, so that two proxies whose compressors do not write the same
//! bytes can be compared by what a reader gets from them.

/// What `body` decodes to with the content encoding `encoding`, if it is one that is decoded
/// here: after `<gzip>` or `<br>` if the compressed stream is whole and nothing follows it, and
/// after a mark that says what is wrong with it otherwise, or which encoding it is of in fact.
pub fn decoded(encoding: &str, body: &[u8]) -> Option<String> {
  let encoding = encoding.trim().to_ascii_lowercase();
  let (plain, problem) = match encoding.as_str() {
    "gzip" => gunzip(body),
    "br" => unbrotli(body),
    _ => return None,
  };
  // A body can be of another encoding than its header says.
  let other = match encoding.as_str() {
    "gzip" => ("br", unbrotli(body)),
    _ => ("gzip", gunzip(body)),
  };
  let (plain, problem) = match (problem, other) {
    (Some(_), (name, (plain, None))) => (plain, Some(format!("in fact {name}"))),
    (problem, _) => (plain, problem.map(str::to_string)),
  };
  let text = String::from_utf8_lossy(&plain);
  Some(match problem {
    Some(problem) => format!("<{encoding}, {problem}>{text}"),
    None => format!("<{encoding}>{text}"),
  })
}

fn gunzip(body: &[u8]) -> (Vec<u8>, Option<&'static str>) {
  let mut inflate = zlib_rs::Inflate::new(true, 15 + 16);
  let mut out = vec![0; 1 << 24];
  let status = inflate.decompress(body, &mut out, zlib_rs::InflateFlush::SyncFlush);
  let problem = match status {
    Ok(zlib_rs::Status::StreamEnd) if inflate.total_in() as usize == body.len() => None,
    Ok(zlib_rs::Status::StreamEnd) => Some("with more after its end"),
    Ok(_) => Some("unfinished"),
    Err(_) => Some("broken"),
  };
  out.truncate(inflate.total_out() as usize);
  (out, problem)
}

fn unbrotli(body: &[u8]) -> (Vec<u8>, Option<&'static str>) {
  let mut out = Vec::new();
  let mut input = body;
  let problem = match brotli::BrotliDecompress(&mut input, &mut out) {
    Ok(()) if input.is_empty() => None,
    Ok(()) => Some("with more after its end"),
    Err(_) => Some("unfinished or broken"),
  };
  (out, problem)
}
