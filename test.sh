#!/usr/bin/env bash
# Runs cert-convert against throwaway certificates. Usage: ./test.sh
set -euo pipefail
cc=$(cd "$(dirname "$0")" && pwd)/cert-convert
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
cd "$dir"
# shellcheck disable=SC2016 # the literal $ is the point
export CERT_PASSWORD='p@ss "w0rd" $x'

fail() { echo "FAIL: $*" >&2; exit 1; }
refuses() { # expected message, then the command
  local want=$1 out; shift
  if out=$("$@" 2>&1 < /dev/null); then fail "should have failed: $*"; fi
  case "$out" in *"$want"*) echo "ok: refuses: $want" ;; *) fail "expected '$want', got: $out" ;; esac
}
same() { cmp "$1" "$2" || fail "$3"; echo "ok: $3"; }
mode() { ls -l "$1" | cut -c1-10; }

# root -> intermediate -> leaf
printf 'basicConstraints=critical,CA:TRUE\n' > ca.ext
new() { openssl req -new -newkey rsa:2048 -nodes -keyout "$1.key" -subj "/CN=$1" -out "$1.csr" 2> /dev/null; }
new root; new inter; new leaf; new other
openssl x509 -req -in root.csr -signkey root.key -extfile ca.ext -days 2 -out root.crt 2> /dev/null
openssl x509 -req -in inter.csr -CA root.crt -CAkey root.key -set_serial 2 -extfile ca.ext -days 2 -out inter.crt 2> /dev/null
openssl x509 -req -in leaf.csr -CA inter.crt -CAkey inter.key -set_serial 3 -days 2 -out leaf.crt 2> /dev/null
openssl pkey -in leaf.key -out want.key
cat leaf.crt inter.crt root.crt > want.crt
cat root.crt inter.crt > chain.crt # deliberately the wrong way round
cat want.crt want.key > want.bundle

"$cc" haproxy leaf.crt leaf.key site.pem chain.crt
same site.pem want.bundle "haproxy bundle is leaf, issuers, key"
[ "$(mode site.pem)" = -rw------- ] || fail "bundle mode is $(mode site.pem)"

# CRLF line endings and no final newline, as in some CA downloads
printf %s "$(sed 's/$/\r/' leaf.crt)" > crlf.crt
"$cc" haproxy crlf.crt leaf.key crlf.pem chain.crt
same crlf.pem want.bundle "handles CRLF and a missing final newline"

"$cc" pem-to-pfx leaf.crt leaf.key site.pfx chain.crt
"$cc" pfx-to-pem site.pfx site
same site-crt.pem want.crt "PFX round trip keeps the chain"
same site-key.pem want.key "PFX round trip keeps the key"
[ "$(mode site-key.pem)" = -rw------- ] || fail "key mode is $(mode site-key.pem)"

"$cc" --old-windows pem-to-pfx leaf.crt leaf.key compat.pfx chain.crt
"$cc" pfx-to-pem compat.pfx compat
same compat-crt.pem want.crt "--old-windows round trip keeps the chain"
same compat-key.pem want.key "--old-windows round trip keeps the key"
openssl pkcs12 -in compat.pfx -info -noout -passin env:CERT_PASSWORD 2> info
[ "$(grep -c 'pbeWithSHA1And3-KeyTripleDES-CBC' info)" -eq 2 ] || fail "--old-windows did not use 3DES: $(cat info)"
openssl asn1parse -inform DER -in compat.pfx | tail -5 | grep ':sha1$' > /dev/null || fail "--old-windows did not use a SHA-1 MAC"
refuses "only works with pem-to-pfx" "$cc" --old-windows pfx-to-pem site.pfx bad

"$cc" pfx-to-cert site.pfx pair
same pair.cert want.crt "pfx-to-cert writes the chain to .cert"
same pair.key want.key "pfx-to-cert writes the key to .key"
[ "$(mode pair.key)" = -rw------- ] || fail ".key mode is $(mode pair.key)"
"$cc" haproxy pair.cert pair.key pair.pem
same pair.pem want.bundle "accepts a .cert and .key pair as input"
rm pair.cert
refuses "pair.key already exists" "$cc" pfx-to-cert site.pfx pair
[ ! -e pair.cert ] || fail "wrote .cert although .key was refused"

"$cc" split want.bundle parts
same parts.cert want.crt "split writes the chain to .cert"
same parts.key want.key "split writes the key to .key"

"$cc" pem-to-der leaf.crt cert.der
openssl x509 -in leaf.crt -outform DER | cmp - cert.der || fail "cert.der is not DER"
"$cc" der-to-pem cert.der cert.pem
same cert.pem leaf.crt "DER round trip keeps the certificate"
"$cc" pem-to-der leaf.key key.der
"$cc" der-to-pem key.der key.pem
same key.pem want.key "DER round trip keeps the key"
"$cc" pem-to-der want.crt first.der 2> warning
same first.der cert.der "pem-to-der takes the first certificate"
grep -q "first of 3" warning || fail "no warning about left out certificates"

"$cc" pem-to-p7b leaf.crt certs.p7b chain.crt
"$cc" p7b-to-pem certs.p7b certs.pem
"$cc" haproxy certs.pem leaf.key p7b.pem
same p7b.pem want.bundle "P7B round trip keeps every certificate"
openssl pkcs7 -in certs.p7b -outform DER -out binary.p7b
"$cc" p7b-to-pem binary.p7b binary.pem
same binary.pem certs.pem "reads a binary P7B"
"$cc" pem-to-p7b want.bundle nokey.p7b
"$cc" p7b-to-pem nokey.p7b nokey.pem
same nokey.pem want.crt "P7B from a bundle leaves the key out"

if openssl pkcs12 -export -legacy -in want.crt -inkey leaf.key -passout env:CERT_PASSWORD -out old.pfx 2> /dev/null; then
  "$cc" pfx-to-pem old.pfx old
  same old-key.pem want.key "reads an old RC2 PFX"
else
  echo "skip: this openssl cannot create an old RC2 PFX"
fi

"$cc" haproxy leaf.crt leaf.key extra.pem other.key 2> /dev/null
cat leaf.crt want.key > want.nochain
same extra.pem want.nochain "works without a chain"

refuses "already exists" "$cc" haproxy leaf.crt leaf.key site.pem
same site.pem want.bundle "existing file is untouched after a refusal"
chmod 644 site.pem
"$cc" -f haproxy leaf.crt leaf.key site.pem
same site.pem want.nochain "-f overwrites"
[ "$(mode site.pem)" = -rw------- ] || fail "-f kept mode $(mode site.pem)"

refuses "does not match" "$cc" haproxy leaf.crt other.key bad.pem
refuses "no PEM certificate" "$cc" haproxy leaf.key leaf.key bad.pem
refuses "no DER certificate" "$cc" der-to-pem leaf.csr bad.pem
refuses "no PEM certificate or private key" "$cc" pem-to-der ca.ext bad.der
refuses "no PEM certificate" "$cc" pem-to-p7b leaf.key bad.p7b
refuses "not a P7B" "$cc" p7b-to-pem leaf.crt bad.pem
refuses "cannot read missing.crt" "$cc" haproxy missing.crt leaf.key bad.pem
refuses "wrong password" env CERT_PASSWORD=nope "$cc" pfx-to-pem site.pfx bad
refuses "no password" env -u CERT_PASSWORD "$cc" pfx-to-pem site.pfx bad
refuses "Usage" "$cc" haproxy leaf.crt
[ -z "$(find . -name 'bad*')" ] || fail "a failed run left output behind"
echo "All tests passed"
