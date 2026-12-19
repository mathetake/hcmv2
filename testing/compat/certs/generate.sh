#!/bin/sh
# Makes the compat suite's test CA, and the proxy's and the client's certificates it signs, and
# the keys OAuth2 clients sign their assertions with.
set -eu
cd "$(dirname "$0")"
key() { openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out "$1"; }
dates="-not_before 20261201000000Z -not_after 21261201000000Z"
key ca.key
openssl req -new -key ca.key -subj "/O=hcmv2 compat/CN=Test CA" -out ca.csr
printf '%s\n' "[x]" "basicConstraints = critical, CA:TRUE" \
  "keyUsage = critical, keyCertSign, cRLSign" "subjectKeyIdentifier = hash" > x.cnf
openssl x509 -req -in ca.csr -signkey ca.key $dates -extfile x.cnf -extensions x -out ca.pem
sign() {
  key "$1.key"
  openssl req -new -key "$1.key" -subj "$2" -out "$1.csr"
  printf '%s\n' "[x]" "subjectAltName = $3" "extendedKeyUsage = $4" \
    "subjectKeyIdentifier = hash" "authorityKeyIdentifier = keyid" > x.cnf
  openssl x509 -req -in "$1.csr" -CA ca.pem -CAkey ca.key -set_serial "0x$(openssl rand -hex 16)" \
    $dates -extfile x.cnf -extensions x -out "$1.pem"
}
sign server "/O=hcmv2 compat/CN=proxy" \
  "URI:spiffe://example.com/proxy, DNS:proxy.example.com" serverAuth
sign client "/O=hcmv2 compat/CN=client" \
  "URI:spiffe://example.com/client, DNS:client.example.com, DNS:alt.example.com, \
IP:10.1.2.3, IP:2001:db8::1, email:client@example.com, \
otherName:1.3.6.1.4.1.311.20.2.3;UTF8:client@example.com, otherName:1.2.3.4;INTEGER:42" clientAuth
rm ca.csr server.csr client.csr x.cnf
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out oauth2_rsa.pem
openssl ecparam -name prime256v1 -genkey -noout -out oauth2_ec.pem
