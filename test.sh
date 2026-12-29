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
printf 'basicConstraints=critical,CA:TRUE\nsubjectKeyIdentifier=hash\n' > ca.ext
echo 'authorityKeyIdentifier=keyid' > leaf.ext
new() { openssl req -new -newkey rsa:2048 -nodes -keyout "$1.key" -subj "/CN=${2:-$1}" -out "$1.csr" 2> /dev/null; }
new root; new inter; new leaf; new other; new old-inter inter
openssl x509 -req -in root.csr -signkey root.key -extfile ca.ext -days 2 -out root.crt 2> /dev/null
openssl x509 -req -in inter.csr -CA root.crt -CAkey root.key -set_serial 2 -extfile ca.ext -days 2 -out inter.crt 2> /dev/null
openssl x509 -req -in old-inter.csr -CA root.crt -CAkey root.key -set_serial 4 -extfile ca.ext -days 2 -out old-inter.crt 2> /dev/null
openssl x509 -req -in leaf.csr -CA inter.crt -CAkey inter.key -set_serial 3 -extfile leaf.ext -days 2 -out leaf.crt 2> /dev/null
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

{ printf '\357\273\277'; cat inter.crt root.crt; } > chain=bom.crt
"$cc" haproxy leaf.crt leaf.key bom.pem chain=bom.crt
same bom.pem want.bundle "reads a chain with a byte order mark and = in its name"

cat old-inter.crt inter.crt root.crt > renewed.crt
"$cc" haproxy leaf.crt leaf.key renewed.pem renewed.crt 2> /dev/null
same renewed.pem want.bundle "picks the right one of two issuers with the same name"

"$cc" haproxy want.crt leaf.key twice.pem chain.crt 2> /dev/null
same twice.pem want.bundle "writes the root once when both files hold it"

"$cc" pem-to-pfx leaf.crt leaf.key site.pfx chain.crt
"$cc" pfx-to-pem site.pfx site
same site-crt.pem want.crt "PFX round trip keeps the chain"
same site-key.pem want.key "PFX round trip keeps the key"
[ "$(mode site-key.pem)" = -rw------- ] || fail "key mode is $(mode site-key.pem)"

printf 'typed \ntyped \n' | env -u CERT_PASSWORD "$cc" pem-to-pfx leaf.crt leaf.key typed.pfx chain.crt 2> /dev/null
openssl pkcs12 -in typed.pfx -noout -passin 'pass:typed ' 2> /dev/null || fail "a typed password lost its last space"
printf 'typed \n' | env -u CERT_PASSWORD "$cc" pfx-to-pem typed.pfx typed 2> /dev/null
same typed-crt.pem want.crt "keeps a space at the end of a typed password"

case "$(openssl version)" in
  LibreSSL*) refuses "LibreSSL cannot use letters" env CERT_PASSWORD='lykilorð' "$cc" pem-to-pfx leaf.crt leaf.key bad.pfx ;;
  *)
    CERT_PASSWORD='lykilorð' "$cc" pem-to-pfx leaf.crt leaf.key accent.pfx
    CERT_PASSWORD='lykilorð' "$cc" pfx-to-pem accent.pfx accent
    same accent-key.pem want.key "accepts letters outside ASCII in a password"
    ;;
esac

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

# Only Java's keytool can put two keys in one PFX.
openssl req -x509 -new -key other.key -subj /CN=other -days 2 -out other.crt 2> /dev/null
openssl pkcs12 -export -in other.crt -inkey other.key -name other -passout env:CERT_PASSWORD -out two.pfx
if keytool -importkeystore -noprompt -srckeystore site.pfx -srcstoretype PKCS12 -srcstorepass "$CERT_PASSWORD" \
  -destkeystore two.pfx -deststoretype PKCS12 -deststorepass "$CERT_PASSWORD" > /dev/null 2>&1; then
  "$cc" pfx-to-pem two.pfx two 2> warning
  grep -q "several private keys" warning || fail "no warning about the second key"
  echo "ok: warns when a PFX holds several keys"
else
  echo "skip: no keytool to make a PFX with two keys"
fi

"$cc" haproxy leaf.crt leaf.key extra.pem
cat leaf.crt want.key > want.nochain
same extra.pem want.nochain "works without a chain"

refuses "already exists" "$cc" haproxy leaf.crt leaf.key site.pem
same site.pem want.bundle "existing file is untouched after a refusal"
gid=$(id -G | awk '{ print $NF }') # another group of this user, if there is one
[ "$(id -u)" -ne 0 ] || gid=99
chgrp "$gid" site.pem
chmod 440 site.pem
"$cc" -f haproxy leaf.crt leaf.key site.pem
same site.pem want.nochain "-f overwrites"
[ "$(mode site.pem)" = -r--r----- ] || fail "-f changed the mode to $(mode site.pem)"
[ "$(ls -ln site.pem | awk '{ print $4 }')" = "$gid" ] || fail "-f changed the group"

ln -s site.pem link.pem
refuses "not a plain file" "$cc" -f haproxy leaf.crt leaf.key link.pem
mkfifo pipe.pem # stands in for a device such as /dev/null
refuses "not a plain file" "$cc" -f haproxy leaf.crt leaf.key pipe.pem

openssl x509 -in inter.crt -outform DER -out chain.der
refuses "no PEM certificate found in: chain.der" "$cc" haproxy leaf.crt leaf.key bad.pem chain.der
refuses "password is empty" env CERT_PASSWORD= "$cc" pem-to-pfx leaf.crt leaf.key bad.pfx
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
