//! Appending a few bytes without calling `memcpy`, whose call costs more than the copy for a
//! header name or an access log field.

/// Appends `s` to `out`, as `extend_from_slice` does.
#[inline]
pub fn append(out: &mut Vec<u8>, s: &[u8]) {
  let n = s.len();
  if n > 16 {
    out.extend_from_slice(s);
    return;
  }
  out.reserve(n);
  let len = out.len();
  // SAFETY: `out` has room for `n` more bytes, which each copy below writes within, reading only
  // within `s`: two copies of the same width that overlap in the middle cover any length from that
  // width to twice it.
  unsafe {
    let dst = out.as_mut_ptr().add(len);
    let src = s.as_ptr();
    if n >= 8 {
      let head = src.cast::<u64>().read_unaligned();
      let tail = src.add(n - 8).cast::<u64>().read_unaligned();
      dst.cast::<u64>().write_unaligned(head);
      dst.add(n - 8).cast::<u64>().write_unaligned(tail);
    } else if n >= 4 {
      let head = src.cast::<u32>().read_unaligned();
      let tail = src.add(n - 4).cast::<u32>().read_unaligned();
      dst.cast::<u32>().write_unaligned(head);
      dst.add(n - 4).cast::<u32>().write_unaligned(tail);
    } else if n > 0 {
      *dst = *src;
      *dst.add(n / 2) = *src.add(n / 2);
      *dst.add(n - 1) = *src.add(n - 1);
    }
    out.set_len(len + n);
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn appends_as_extend_from_slice_does_at_every_length() {
    let source: Vec<u8> = (1 ..= 40).collect();
    for n in 0 ..= source.len() {
      for start in [0, 3] {
        let s = &source[start .. (start + n).min(source.len())];
        for capacity in [0, 5, 64] {
          let mut out = Vec::with_capacity(capacity);
          out.extend_from_slice(b"ab");
          let mut expected = out.clone();
          append(&mut out, s);
          expected.extend_from_slice(s);
          assert_eq!(out, expected, "{n} bytes from {start}, room for {capacity}");
        }
      }
    }
  }

  #[test]
  fn appending_to_a_full_vector_grows_it() {
    let mut out = vec![7u8; 4];
    out.shrink_to_fit();
    append(&mut out, b"xyz");
    append(&mut out, b"");
    append(&mut out, b"0123456789");
    assert_eq!(out, b"\x07\x07\x07\x07xyz0123456789");
  }
}
