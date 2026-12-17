//! What peers send, made at random, for the tests of what reads it: mostly what a peer sends, so
//! that a test gets past the first message, and now and then what none does.

/// One of `of`.
pub(crate) fn one<T: Copy>(rnd: &mut impl FnMut() -> u64, of: &[T]) -> T {
  of[(rnd() % of.len() as u64) as usize]
}

/// Headers and a body after a first line as a peer sends them.
pub(crate) fn fair_rest(rnd: &mut impl FnMut() -> u64, out: &mut Vec<u8>) {
  out.extend_from_slice(b"Host: h\r\n");
  for _ in 0 .. rnd() % 4 {
    let others = [
      "Connection: keep-alive",
      "X-A: b",
      "Cookie: a=b",
      "Cookie: c=d",
      "TE: trailers",
      "Accept: */*",
      "X-Empty:",
      "x_under: 1",
    ];
    out.extend_from_slice(one(rnd, &others).as_bytes());
    out.extend_from_slice(b"\r\n");
  }
  if rnd().is_multiple_of(16) {
    out.extend_from_slice(b"Connection: close\r\n");
  }
  match rnd() % 4 {
    0 => {
      let length = one(rnd, &[0usize, 1, 5, 100, 5000]);
      out.extend_from_slice(format!("Content-Length: {length}\r\n\r\n").as_bytes());
      out.extend(vec![b'b'; length]);
    },
    1 => {
      out.extend_from_slice(b"Transfer-Encoding: chunked\r\n\r\n");
      for _ in 0 .. rnd() % 4 {
        let n = one(rnd, &[1usize, 5, 16, 100, 5000]);
        out.extend_from_slice(format!("{n:x}{}\r\n", one(rnd, &["", "", ";a=b"])).as_bytes());
        out.extend(vec![b'c'; n]);
        out.extend_from_slice(b"\r\n");
      }
      let last = one(
        rnd,
        &["0\r\n\r\n", "0\r\n\r\n", "0\r\nX-Trailer: 1\r\n\r\n"],
      );
      out.extend_from_slice(last.as_bytes());
    },
    _ => out.extend_from_slice(b"\r\n"),
  }
}

/// Headers and a body after a first line, at random: nearly what a peer sends.
pub(crate) fn any_rest(rnd: &mut impl FnMut() -> u64, eol: &str, out: &mut Vec<u8>) {
  let mut headers: Vec<String> = Vec::new();
  if !rnd().is_multiple_of(8) {
    let host = one(rnd, &["h", "h", "h:80", "", "a b", "[::1]"]);
    headers.push(format!("Host: {host}"));
  }
  let length = one(rnd, &[0usize, 1, 5, 100, 5000]);
  let framing = rnd() % 8;
  if matches!(framing, 1 | 3) {
    headers.push(format!("Content-Length: {length}"));
  }
  if matches!(framing, 2 | 3) {
    let codings = [
      "chunked",
      "chunked",
      "chunked",
      "Chunked",
      "gzip, chunked",
      "gzip",
      "chunked, chunked",
      "identity",
    ];
    headers.push(format!("Transfer-Encoding: {}", one(rnd, &codings)));
  }
  if framing == 4 {
    let lengths = [
      "-1",
      "abc",
      "5, 5",
      "5,6",
      "99999999999999999999",
      "+5",
      " 5 ",
      "0x5",
      "",
    ];
    headers.push(format!("Content-Length: {}", one(rnd, &lengths)));
  }
  for _ in 0 .. rnd() % 5 {
    let others = [
      "Connection: close",
      "Connection: keep-alive",
      "Connection: upgrade",
      "Connection: te, x-a",
      "Upgrade: websocket",
      "Upgrade: h2c",
      "Expect: 100-continue",
      "Expect: other",
      "X-A: b",
      "x_under: 1",
      "X-Fold: a\r\n b",
      "No-Colon",
      ": no-name",
      "X-Nul: a\0b",
      "X Space: 1",
      "TE: trailers",
      "Proxy-Connection: keep-alive",
      "Content-Length: 5",
      "Transfer-Encoding: chunked",
      "Host: other",
      "HTTP2-Settings: AAMAAABkAAQAAP__",
      "Cookie: a=b",
      "Cookie: c=d",
      "X-Empty:",
      "X-Tab:\tv\t",
      "Sec-WebSocket-Accept: x",
      "Keep-Alive: timeout=5",
    ];
    headers.push(one(rnd, &others).to_string());
  }
  if rnd().is_multiple_of(40) {
    let long = "v".repeat(one(rnd, &[1000, 61_000, 100_000]));
    headers.push(format!("X-Long: {long}"));
  }
  if rnd().is_multiple_of(40) {
    for i in 0 .. one(rnd, &[95, 99, 100, 101, 200]) {
      headers.push(format!("X-{i}: 1"));
    }
  }
  for h in headers {
    out.extend_from_slice(h.as_bytes());
    out.extend_from_slice(eol.as_bytes());
  }
  out.extend_from_slice(eol.as_bytes());
  if matches!(framing, 1 | 4 | 5) {
    // A byte less or more than the length, now and then.
    let off = one(rnd, &[0usize, 0, 0, 0, 0, 0, 1, 2]);
    out.extend(vec![
      b'b';
      (length + off).saturating_sub(one(rnd, &[0, 0, 0, 1]))
    ]);
  }
  if matches!(framing, 2 | 3) {
    for _ in 0 .. rnd() % 4 {
      let n = one(rnd, &[1usize, 5, 16, 100, 5000]);
      let extension = one(rnd, &["", "", "", ";a=b", " ; x", ";\"q\""]);
      out.extend_from_slice(format!("{n:x}{extension}\r\n").as_bytes());
      out.extend(vec![b'c'; n]);
      out.extend_from_slice(one(rnd, &["\r\n", "\r\n", "\r\n", "\r\n", "\n", ""]).as_bytes());
    }
    let last = [
      "0\r\n\r\n",
      "0\r\n\r\n",
      "0\r\n\r\n",
      "0\r\nX-Trailer: 1\r\n\r\n",
      "0\r\nX-Trailer: 1\r\nNo-Colon\r\n\r\n",
      "0;x\r\n\r\n",
      "zz\r\n",
      "FFFFFFFFFFFFFFFFF\r\n",
      "-1\r\n",
      "\r\n",
      "0\r\n",
      "",
    ];
    out.extend_from_slice(one(rnd, &last).as_bytes());
  }
}

/// What a peer wrote, with a byte changed or its end missing now and then.
pub(crate) fn damaged(rnd: &mut impl FnMut() -> u64, mut bytes: Vec<u8>) -> Vec<u8> {
  if rnd().is_multiple_of(8) && !bytes.is_empty() {
    let at = (rnd() % bytes.len() as u64) as usize;
    let any = rnd() as u8;
    bytes[at] = one(rnd, &[0, b'\r', b'\n', b' ', b':', b'0', 0xff, any]);
  }
  if rnd().is_multiple_of(16) {
    bytes.truncate((rnd() % (bytes.len() as u64 + 1)) as usize);
  }
  bytes
}
