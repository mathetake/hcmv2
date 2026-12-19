use super::*;

/// Made with `openssl x509 -req -set_serial 0x00f1e2d3c4b5a69788 -not_before 20260102030405Z
/// -not_after 20991231235959Z`, the subject `/O=First Org/O=Second Org/CN=old/CN=client`, and
/// SANs of each type, othernames of a UTF8String, an INTEGER, an OID, a BOOLEAN and an IA5String.
const CERTIFICATE: &str = "\
-----BEGIN CERTIFICATE-----
MIICnDCCAkGgAwIBAgIJAPHi08S1ppeIMAoGCCqGSM49BAMCMEgxEjAQBgNVBAoM
CUZpcnN0IE9yZzETMBEGA1UECgwKU2Vjb25kIE9yZzEMMAoGA1UEAwwDb2xkMQ8w
DQYDVQQDDAZjbGllbnQwIBcNMjYwMTAyMDMwNDA1WhgPMjA5OTEyMzEyMzU5NTla
MEgxEjAQBgNVBAoMCUZpcnN0IE9yZzETMBEGA1UECgwKU2Vjb25kIE9yZzEMMAoG
A1UEAwwDb2xkMQ8wDQYDVQQDDAZjbGllbnQwWTATBgcqhkjOPQIBBggqhkjOPQMB
BwNCAARS+ShqMG4fnIsr79l18kLG4OiZ5u0lbc62Ej29/xPZB4E0ktnB38ZMaryV
LJPnMDfkHVvKXs+lQsC9bTHnb015o4IBEDCCAQwwCQYDVR0TBAIwADCB3wYDVR0R
BIHXMIHUhhtzcGlmZmU6Ly9leGFtcGxlLmNvbS9jbGllbnSCEmNsaWVudC5leGFt
cGxlLmNvbYcECgECA4cQIAENuAAAAAAAAAAAAAAAAYcQAAAAAAAAAAAAAP//CgEC
A4ESY2xpZW50QGV4YW1wbGUuY29toCAGCisGAQQBgjcUAgOgEgwQdXNlckBleGFt
cGxlLmNvbaAWBgMqAwSgDwINAY7pD/bDc+DuTj8K0qAPBgMqAwWgCAYGKoZIhvcN
oAoGAyoDBqADAQH/oAwGAyoDB6AFFgNpYTUwHQYDVR0OBBYEFOfX3xERU/RyJ1MR
+JpYq2KiILnAMAoGCCqGSM49BAMCA0kAMEYCIQD02ETle9d3qYnxSzgLNex+4doA
NGiSpRfsE5MUzFKAVQIhAIS0PJa5l5rITJyqLJeZKmTqeI8iCDsVJ7kNCJUngR/T
-----END CERTIFICATE-----
";

#[test]
fn a_certificate_gives_what_boringssl_and_envoy_read_of_it() {
  let c = Certificate::from_pem(CERTIFICATE).unwrap();
  assert_eq!(c.serial, "f1e2d3c4b5a69788");
  assert_eq!(c.sha1, "30a5505e164c15fbbd1d49fd11eb861d2c28b9de");
  assert_eq!(
    c.sha256,
    "abd23e0d3902953ae27910acea29b1ec549f65c8f429c4cf1bda076af9188656"
  );
  // A UTCTime and a GeneralizedTime.
  assert_eq!(c.not_before, Some(1_767_323_045));
  assert_eq!(c.not_after, Some(4_102_444_799));
  assert_eq!(c.ip_sans, ["10.1.2.3", "2001:db8::1", "::ffff:10.1.2.3"]);
  assert_eq!(c.email_sans, ["client@example.com"]);
  assert_eq!(
    c.othername_sans,
    [
      "user@example.com",
      "123456789012345678901234567890",
      "1.2.840.113549",
      "true",
      "ia5"
    ]
  );
  assert_eq!(c.extension_oids, ["2.5.29.19", "2.5.29.17", "2.5.29.14"]);
  assert_eq!(c.common_name, "client");
  assert_eq!(c.organization_names, ["First Org", "Second Org"]);
}

#[test]
fn what_is_not_a_certificate_has_no_details() {
  assert_eq!(Certificate::from_pem(""), None);
  assert_eq!(
    Certificate::from_pem("-----BEGIN CERTIFICATE-----\n!!\n"),
    None
  );
  assert_eq!(Certificate::from_der(&[0x30, 0x00]), None);
}

#[test]
fn ip_addresses_are_written_as_inet_ntop_writes_them() {
  let v6 = |s: &str| ip_text(&s.parse::<Ipv6Addr>().unwrap().octets());
  assert_eq!(v6("::1"), "::1");
  assert_eq!(v6("::"), "::");
  assert_eq!(v6("::10.1.2.3"), "::10.1.2.3");
  assert_eq!(v6("::0.0.0.2"), "::0.0.0.2");
  assert_eq!(v6("::ffff:10.1.2.3"), "::ffff:10.1.2.3");
  assert_eq!(v6("2001:db8:0:0:1:0:0:1"), "2001:db8::1:0:0:1");
  assert_eq!(v6("fe80::1:2"), "fe80::1:2");
  assert_eq!(ip_text(&[10, 0, 0, 1]), "10.0.0.1");
  assert_eq!(ip_text(&[1, 2, 3]), "");
}

#[test]
fn integers_are_read_in_twos_complement() {
  assert_eq!(hex(&magnitude(&[0x00, 0x80])), "80");
  assert_eq!(hex(&magnitude(&[0x0a])), "0a");
  assert_eq!(hex(&magnitude(&[0xff])), "01");
  assert_eq!(hex(&magnitude(&[0xff, 0x00])), "0100");
  assert_eq!(decimal(&magnitude(&[0x01, 0x00])), "256");
  assert_eq!(decimal(&[]), "0");
  assert!(negative(&[0x80]) && !negative(&[0x7f]));
}

#[test]
fn strings_are_converted_to_utf8() {
  let e = |tag: u8, contents: &'static [u8]| Element {
    tag,
    contents,
    encoding: contents,
  };
  assert_eq!(
    utf8(&e(0x1e, &[0x00, 0x41, 0x30, 0x42])).as_deref(),
    Some("A\u{3042}")
  );
  assert_eq!(utf8(&e(0x1c, &[0, 0, 0, 0x41])).as_deref(), Some("A"));
  assert_eq!(utf8(&e(0x14, &[0xe9])).as_deref(), Some("\u{e9}"));
  assert_eq!(utf8(&e(0x0c, &[0xff])), None);
}
