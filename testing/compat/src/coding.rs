//! Decoding of compressed bodies, so that two proxies whose compressors do not write the same
//! bytes can be compared by what a reader gets from them.

use std::sync::OnceLock;

/// What `body` decodes to with the content encoding `encoding`, if it is one that is decoded
/// here: after `<gzip>`, `<br>` or `<zstd>` if the compressed stream is whole and nothing follows
/// it, and after a mark that says what is wrong with it otherwise, which encoding it is of in
/// fact, or that it takes [`dictionary`] to decode it.
pub fn decoded(encoding: &str, body: &[u8]) -> Option<String> {
  let encoding = encoding.trim().to_ascii_lowercase();
  let (plain, problem) = match encoding.as_str() {
    "gzip" => gunzip(body),
    "br" => unbrotli(body),
    "zstd" => match unzstd(body, &[]) {
      (plain, Some("broken")) => match unzstd(body, dictionary()) {
        (plain, None) => (plain, Some("with the dictionary")),
        _ => (plain, Some("broken")),
      },
      whole_or_not => whole_or_not,
    },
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

fn unzstd(body: &[u8], dictionary: &[u8]) -> (Vec<u8>, Option<&'static str>) {
  let mut dctx = zstd_safe::DCtx::create();
  if !dictionary.is_empty() && dctx.load_dictionary(dictionary).is_err() {
    return (Vec::new(), Some("broken"));
  }
  let mut out = Vec::with_capacity(1 << 24);
  let mut input = zstd_safe::InBuffer::around(body);
  let mut problem = Some("unfinished");
  while input.pos() < body.len() {
    let at = out.len();
    if at == out.capacity() {
      out.reserve(1 << 20);
    }
    let mut room = zstd_safe::OutBuffer::around_pos(&mut out, at);
    problem = match dctx.decompress_stream(&mut room, &mut input) {
      Err(_) => return (Vec::new(), Some("broken")),
      // The frame is at its end.
      Ok(0) if input.pos() < body.len() => return (out, Some("with more after its end")),
      Ok(0) => None,
      Ok(_) => Some("unfinished"),
    };
  }
  (out, problem)
}

/// `plain` compressed whole with the content encoding `encoding`: `gzip`, `br` or `zstd`, or
/// `zstd-dict` for Zstandard with [`dictionary`].
pub fn encoded(encoding: &str, plain: &[u8]) -> Vec<u8> {
  match encoding {
    "gzip" => {
      let mut out = vec![0; plain.len() + 1024];
      let config = zlib_rs::DeflateConfig {
        window_bits: 15 + 16,
        ..Default::default()
      };
      let (coded, code) = zlib_rs::compress_slice(&mut out, plain, config);
      assert_eq!(code, zlib_rs::ReturnCode::Ok);
      coded.to_vec()
    },
    "br" => {
      let mut out = Vec::new();
      let params = brotli::enc::BrotliEncoderParams::default();
      brotli::BrotliCompress(&mut &plain[..], &mut out, &params).unwrap();
      out
    },
    "zstd" | "zstd-dict" => {
      let mut cctx = zstd_safe::CCtx::create();
      if encoding == "zstd-dict" {
        cctx.load_dictionary(dictionary()).unwrap();
      }
      let mut out = Vec::with_capacity(plain.len() + 1024);
      cctx.compress2(&mut out, plain).unwrap();
      out
    },
    _ => panic!("no encoding {encoding}"),
  }
}

/// A Zstandard dictionary for the tests, which Zstandard makes of the same samples each time.
pub fn dictionary() -> &'static [u8] {
  static DICTIONARY: OnceLock<Vec<u8>> = OnceLock::new();
  DICTIONARY.get_or_init(|| {
    const WORDS: [&str; 8] = [
      "quick", "brown", "fox", "jumps", "over", "lazy", "dog", "the",
    ];
    let samples: Vec<Vec<u8>> = (0 .. 400usize)
      .map(|seed| {
        (0 .. 8)
          .map(|i| {
            let n = seed * 31 + i * 17;
            format!(
              "the {} {} {} over the {} dog, {} times. ",
              WORDS[n % 8],
              WORDS[n / 8 % 8],
              WORDS[n / 3 % 8],
              WORDS[n / 5 % 8],
              n * 7919 % 100_000,
            )
          })
          .collect::<String>()
          .into_bytes()
      })
      .collect();
    let sizes: Vec<usize> = samples.iter().map(Vec::len).collect();
    let mut dictionary = Vec::with_capacity(8192);
    zstd_safe::train_from_buffer(&mut dictionary, &samples.concat(), &sizes)
      .expect("Zstandard makes a dictionary of the samples");
    dictionary
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  fn zstd(plain: &[u8], dictionary: &[u8]) -> Vec<u8> {
    let mut cctx = zstd_safe::CCtx::create();
    if !dictionary.is_empty() {
      cctx.load_dictionary(dictionary).unwrap();
    }
    let mut out = Vec::with_capacity(plain.len() + 1024);
    cctx.compress2(&mut out, plain).unwrap();
    out
  }

  #[test]
  fn zstd_bodies_decode_or_say_what_is_wrong_with_them() {
    let plain = b"a body, a body, a body, a body, a body";
    let whole = zstd(plain, &[]);
    let text = String::from_utf8_lossy(plain);
    assert_eq!(decoded("zstd", &whole), Some(format!("<zstd>{text}")));
    assert_eq!(decoded(" ZSTD ", &whole), Some(format!("<zstd>{text}")));
    assert_eq!(
      decoded("zstd", &[&whole[..], b"x"].concat()),
      Some(format!("<zstd, with more after its end>{text}"))
    );
    let cut = decoded("zstd", &whole[.. whole.len() - 1]).unwrap();
    assert!(cut.starts_with("<zstd, unfinished>"), "{cut}");
    assert_eq!(decoded("zstd", b""), Some("<zstd, unfinished>".to_string()));
    assert_eq!(
      decoded("zstd", b"plain"),
      Some("<zstd, broken>".to_string())
    );
    assert_eq!(
      decoded("zstd", &zstd(plain, dictionary())),
      Some(format!("<zstd, with the dictionary>{text}"))
    );
    assert_eq!(decoded("gzip", &whole), Some("<gzip, broken>".to_string()));
    assert_eq!(dictionary(), dictionary());
    assert!(zstd_safe::get_dict_id_from_dict(dictionary()).is_some());
  }
}
