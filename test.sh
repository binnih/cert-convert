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

sed 's/^-----.*-----$/& /' chain.crt > spaces.crt # openssl ignores a space after these lines, so must we
"$cc" haproxy leaf.crt leaf.key spaces.pem spaces.crt
same spaces.pem want.bundle "reads a chain with a space after its BEGIN and END lines"

cat old-inter.crt inter.crt root.crt > renewed.crt
"$cc" haproxy leaf.crt leaf.key renewed.pem renewed.crt 2> /dev/null
same renewed.pem want.bundle "picks the right one of two issuers with the same name"

# The same CA certificate, but expired. Only "openssl ca" can set past dates in every version.
printf '%s\n' '[ca]' default_ca=d '[d]' database=index new_certs_dir=. serial=serial crlnumber=serial \
  default_md=sha256 default_crl_days=2 unique_subject=no policy=p '[p]' commonName=supplied > ca.cnf
touch index; echo 10 > serial
openssl ca -config ca.cnf -batch -notext -in inter.csr -cert root.crt -keyfile root.key -extfile ca.ext \
  -startdate 200101000000Z -enddate 200201000000Z -out expired.crt 2> /dev/null
cat expired.crt chain.crt > expired-first.crt
cat chain.crt expired.crt > expired-last.crt
for order in first last; do
  "$cc" haproxy leaf.crt leaf.key "expired-$order.pem" "expired-$order.crt" 2> /dev/null
  same "expired-$order.pem" want.bundle "leaves out an expired issuer that comes $order"
done

sign() { # NAME CA EXT START END OUT
  openssl ca -config ca.cnf -batch -notext -in "$1.csr" -cert "$2.crt" -keyfile "$2.key" -extfile "$3" \
    -startdate "${4}000000Z" -enddate "${5}000000Z" -out "$6" 2> /dev/null
}
# Certificates for one key, as after renewals that kept it. As text, Oct sorts before Sep.
sign leaf inter leaf.ext 200930 491002 leaf-older.crt
sign leaf inter leaf.ext 201001 490930 leaf-tie.crt
sign leaf inter leaf.ext 201001 491001 leaf-best.crt
sign leaf inter leaf.ext 201002 201003 leaf-expired.crt
sign leaf inter leaf.ext 480101 491003 leaf-future.crt
cat leaf-best.crt inter.crt root.crt want.key > want.renewal
for order in "older tie best expired future" "future expired best tie older"; do
  for name in $order; do cat "leaf-$name.crt"; done > renewals.crt
  "$cc" -f haproxy renewals.crt leaf.key renewal.pem chain.crt 2> /dev/null
  same renewal.pem want.renewal "takes the newest valid certificate from: $order"
done

sign inter root ca.ext 200101 491001 inter-long.crt
cat leaf.crt inter-long.crt root.crt want.key > want.long
for order in "inter inter-long" "inter-long inter"; do
  cat "${order% *}.crt" "${order#* }.crt" root.crt > issuers.crt
  "$cc" -f haproxy leaf.crt leaf.key long.pem issuers.crt 2> /dev/null
  same long.pem want.long "takes the issuer that ends last from: $order"
done

# CHAIN can hold a certificate for the same key that would win, had it been in CERT.
cat leaf-older.crt leaf-tie.crt > cert-both.crt
cat leaf-best.crt chain.crt > chain-best.crt
for want in "leaf-older leaf-older" "leaf-expired leaf-expired" "leaf-future leaf-future" "cert-both leaf-tie"; do
  cat "${want#* }.crt" inter.crt root.crt want.key > want.named
  "$cc" -f haproxy "${want% *}.crt" leaf.key named.pem chain-best.crt 2> /dev/null
  same named.pem want.named "takes the certificate from ${want% *}.crt, not another one from the chain file"
done
"$cc" haproxy chain.crt leaf.key swapped.pem leaf.crt
same swapped.pem want.bundle "finds the certificate in the chain file if it is only there"

# The same root twice: on its own, and signed by an older root (cross-signed)
new old-root
openssl x509 -req -in old-root.csr -signkey old-root.key -extfile ca.ext -days 2 -out old-root.crt 2> /dev/null
sign root root ca.ext 200101 491001 root-long.crt
sign root old-root ca.ext 200101 490930 cross.crt
sign root old-root ca.ext 200101 200201 cross-expired.crt
cat leaf.crt inter.crt cross.crt old-root.crt want.key > want.cross
cat leaf.crt inter.crt cross.crt want.key > want.cross-only
cat leaf.crt inter.crt root-long.crt want.key > want.cross-expired
for order in "cross root-long" "root-long cross"; do
  cat inter.crt "${order% *}.crt" "${order#* }.crt" > roots.crt
  "$cc" -f haproxy leaf.crt leaf.key cross.pem <(cat roots.crt old-root.crt) 2> /dev/null
  same cross.pem want.cross "takes the root that an older root signed from: $order"
  "$cc" -f haproxy leaf.crt leaf.key cross.pem roots.crt 2> /dev/null
  same cross.pem want.cross-only "does so without the older root from: $order"
done
cat inter.crt cross-expired.crt root-long.crt old-root.crt > roots.crt
"$cc" -f haproxy leaf.crt leaf.key cross.pem roots.crt 2> /dev/null
same cross.pem want.cross-expired "takes the root on its own if the older root's signature expired"

"$cc" haproxy leaf.crt leaf.key piped.pem <(cat chain.crt)
same piped.pem want.bundle "reads a chain from a pipe"

echo 'authorityKeyIdentifier=issuer:always' > name.ext
openssl x509 -req -in leaf.csr -CA inter.crt -CAkey inter.key -set_serial 5 -extfile name.ext -days 2 -out name.crt 2> /dev/null
"$cc" haproxy name.crt leaf.key name.pem chain.crt
cat name.crt inter.crt root.crt want.key > want.name
same name.pem want.name "finds the issuer of a certificate that has no key ID for it"
"$cc" -f haproxy name.crt leaf.key name.pem expired-last.crt 2> /dev/null
same name.pem want.name "leaves out an expired issuer without a key ID to go by"
sign old-inter root ca.ext 200101 491001 rekeyed.crt
"$cc" -f haproxy name.crt leaf.key name.pem <(cat rekeyed.crt chain.crt) 2> /dev/null
same name.pem want.name "checks the signature if there is no key ID to go by"
for days in 2 3; do
  openssl ecparam -name prime256v1 -genkey -noout -out ec-$days.key
  openssl req -x509 -new -key ec-$days.key -subj /CN=ec -days $days -out ec-$days.crt
done
openssl x509 -req -in leaf.csr -CA ec-2.crt -CAkey ec-2.key -set_serial 6 -extfile name.ext -days 2 -out ec-leaf.crt 2> /dev/null
cat ec-leaf.crt ec-2.crt want.key > want.ec
"$cc" haproxy ec-leaf.crt leaf.key ec.pem <(cat ec-3.crt ec-2.crt) 2> /dev/null
same ec.pem want.ec "checks an ECDSA signature too"
"$cc" haproxy leaf.crt leaf.key only-expired.pem expired.crt
cat leaf.crt expired.crt want.key > want.expired
same only-expired.pem want.expired "keeps an expired issuer if there is no other"

"$cc" haproxy want.crt leaf.key twice.pem chain.crt 2> /dev/null
same twice.pem want.bundle "writes the root once when both files hold it"

"$cc" pem-to-pfx leaf.crt leaf.key site.pfx chain.crt
"$cc" pfx-to-pem site.pfx site
same site-crt.pem want.crt "PFX round trip keeps the chain"
openssl pkcs12 -in site.pfx -info -noout -passin env:CERT_PASSWORD 2> info
if grep pbeWithSHA1 info; then fail "a normal PFX uses old encryption"; fi
openssl asn1parse -inform DER -in site.pfx | tail -5 | grep ':sha256$' > /dev/null || fail "a normal PFX did not use a SHA-256 MAC"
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

sed 's/^-----.*-----$/& /' want.bundle > spaces.pem
"$cc" split spaces.pem spaces
same spaces.cert want.crt "split keeps the key out of .cert when there is a space after the END line"
rm parts.cert
refuses "parts.key already exists" "$cc" split want.bundle parts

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

{ printf '\357\273\277'; cat want.crt; } > bom.crt
"$cc" pem-to-der bom.crt bom.der 2> /dev/null
same bom.der cert.der "pem-to-der reads a file with a byte order mark"
"$cc" pem-to-p7b bom.crt bom.p7b
"$cc" p7b-to-pem bom.p7b bom.pem2
same bom.pem2 want.crt "pem-to-p7b reads a file with a byte order mark"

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
openssl ca -config ca.cnf -gencrl -cert root.crt -keyfile root.key -out crl.pem 2> /dev/null
openssl crl2pkcs7 -in crl.pem -certfile want.crt -out crl.p7b
"$cc" p7b-to-pem crl.p7b crl.crt
same crl.crt want.crt "leaves a revocation list in a P7B out"
openssl crl2pkcs7 -in crl.pem -out only-crl.p7b
refuses "only-crl.p7b contains no certificates" "$cc" p7b-to-pem only-crl.p7b bad.pem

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

"$cc" haproxy leaf.crt leaf.key wrong.pem old-inter.crt 2> warning
same wrong.pem want.nochain "leaves out an issuer with the right name but another key"
grep -q "left out 1" warning || fail "no warning about the wrong issuer"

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

openssl x509 -in leaf.crt -outform DER -out public.der
cp leaf.crt public.pem
touch public.pfx
chmod 644 public.pem public.der public.pfx
"$cc" -f haproxy public.pem leaf.key public.pem 2> warning
grep -q "did not hold a private key before" warning || fail "no warning about a key in a public file"
"$cc" -f pem-to-der leaf.key public.der 2> /dev/null
"$cc" -f pem-to-pfx leaf.crt leaf.key public.pfx 2> /dev/null
for file in public.*; do [ "$(mode "$file")" = -rw------- ] || fail "everyone can read the new key in $file"; done
echo "ok: -f does not give a key the permissions of a file without one"
chmod 640 public.*
"$cc" -f pem-to-der leaf.key public.der
"$cc" -f pem-to-pfx leaf.crt leaf.key public.pfx
[ "$(mode public.der) $(mode public.pfx)" = "-rw-r----- -rw-r-----" ] || fail "-f changed the mode of a file that held a key"
echo "ok: -f keeps the permissions of a DER key and a PFX"

# Stand-ins that fail, as for a user who may not change the owner or the group
mkdir no-chown no-chgrp
printf '#!/bin/sh\nexit 1\n' | tee no-chown/chown no-chgrp/chown > no-chgrp/chgrp
chmod +x no-chown/* no-chgrp/*
PATH=$PWD/no-chown:$PATH "$cc" -f haproxy leaf.crt leaf.key site.pem 2> warning
grep -q "could not keep the owner" warning || fail "no warning about the new owner"
[ "$(mode site.pem)" = -r--r----- ] || fail "the mode is $(mode site.pem) after the owner changed"
PATH=$PWD/no-chgrp:$PATH "$cc" -f haproxy leaf.crt leaf.key site.pem 2> warning
grep -q "could not keep the group" warning || fail "no warning about the new group"
[ "$(mode site.pem)" = -rw------- ] || fail "another group can read the key"
echo "ok: warns when -f cannot keep the owner or the group"

if setfacl -m u:99:r site.pem 2> /dev/null; then
  getfacl -c site.pem > want.acl
  "$cc" -f haproxy leaf.crt leaf.key site.pem
  getfacl -c site.pem | cmp - want.acl || fail "-f changed the access rules"
  mkdir no-acl
  printf '#!/bin/sh\nexit 1\n' > no-acl/setfacl
  chmod +x no-acl/setfacl
  PATH=$PWD/no-acl:$PATH "$cc" -f haproxy leaf.crt leaf.key site.pem 2> warning
  grep -q "could not keep the access rules" warning || fail "no warning about the access rules"
  [ "$(mode site.pem)" = -rw------- ] || fail "the group got the rights of the access rules"
  echo "ok: -f keeps access rules, or else makes the file private"
else
  echo "skip: no setfacl to give a file access rules"
fi

# Stand-in for a disk that is full once the key is written
mkdir disk-full
printf '#!/bin/sh\ncase $2 in */chain.pem) exit 1 ;; esac\nexec /bin/cat "$@"\n' > disk-full/cat
chmod +x disk-full/cat
echo old | tee pair-old.key > pair-old.cert
refuses "could not write pair-old.cert" env PATH="$PWD/disk-full:$PATH" "$cc" -f split want.bundle pair-old
same pair-old.key pair-old.cert "a failed split keeps the old key with the old certificate"
[ "$(ls pair-old.*)" = "$(printf 'pair-old.cert\npair-old.key')" ] || fail "a failed split left a copy of the key"

# The same while the chain is written: that cat reads a pipe, so it gets no arguments.
mkdir temp-full
printf '#!/bin/sh\n[ $# -eq 0 ] || exec /bin/cat "$@"\necho temp-full >&2\nexit 1\n' > temp-full/cat
chmod +x temp-full/cat
refuses "temp-full" env PATH="$PWD/temp-full:$PATH" "$cc" haproxy leaf.crt leaf.key bad.pem chain.crt
# A limit on file size makes writes fail like a full disk does.
# shellcheck disable=SC2016 # the inner bash expands $1
refuses "temporary folder is full" bash -c 'trap "" XFSZ; ulimit -f 1; "$1" der-to-pem key.der bad.pem' - "$cc"

# Stand-ins for mv: one fails, one is stopped before it renames, one just after
mkdir mv-fails mv-stopped mv-then-stopped temp
printf '#!/bin/sh\nexit 1\n' > mv-fails/mv
printf '#!/bin/sh\nkill -TERM $PPID\n' > mv-stopped/mv
printf '#!/bin/sh\n/bin/mv "$@"\nkill -TERM $PPID\n' > mv-then-stopped/mv
chmod +x mv-*/mv
refuses "could not write bad.pem" env PATH="$PWD/mv-fails:$PATH" "$cc" haproxy leaf.crt leaf.key bad.pem
if PATH=$PWD/mv-stopped:$PATH TMPDIR=$PWD/temp "$cc" haproxy leaf.crt leaf.key bad.pem; then fail "was not stopped"; fi
[ -z "$(ls temp)" ] || fail "a stopped run left the key in the temporary folder"
cp want.bundle own.cert
if PATH=$PWD/mv-then-stopped:$PATH "$cc" -f split own.cert own; then fail "was not stopped"; fi
same own.key want.key "a stopped split of a bundle onto itself keeps the key"

ln -s site.pem link.pem
refuses "not a plain file" "$cc" -f haproxy leaf.crt leaf.key link.pem
mkfifo pipe.pem # stands in for a device such as /dev/null
refuses "not a plain file" "$cc" -f haproxy leaf.crt leaf.key pipe.pem

openssl x509 -in inter.crt -outform DER -out chain.der
refuses "no PEM certificate found in: chain.der" "$cc" haproxy leaf.crt leaf.key bad.pem chain.der
{ sed 5d inter.crt; cat root.crt; } > damaged.crt
refuses "cannot read a certificate in: leaf.crt damaged.crt" "$cc" haproxy leaf.crt leaf.key bad.pem damaged.crt
# shellcheck disable=SC2016 # the inner bash expands $1
refuses "passwords do not match" env -u CERT_PASSWORD bash -c \
  'printf "one\ntwo\n" | "$1" pem-to-pfx leaf.crt leaf.key bad.pfx' - "$cc"
refuses "password is empty" env CERT_PASSWORD= "$cc" pem-to-pfx leaf.crt leaf.key bad.pfx
refuses "does not match" "$cc" haproxy leaf.crt other.key bad.pem
refuses "no PEM certificate" "$cc" haproxy leaf.key leaf.key bad.pem
refuses "no DER certificate" "$cc" der-to-pem leaf.csr bad.pem
refuses "no PEM certificate or private key" "$cc" pem-to-der ca.ext bad.der
refuses "no PEM certificate" "$cc" pem-to-p7b leaf.key bad.p7b
refuses "not a P7B" "$cc" p7b-to-pem leaf.crt bad.pem
refuses "cannot read missing.crt" "$cc" haproxy missing.crt leaf.key bad.pem
openssl pkcs12 -export -nocerts -inkey leaf.key -passout env:CERT_PASSWORD -out only-key.pfx 2> /dev/null
refuses "only-key.pfx contains no certificate" "$cc" pfx-to-pem only-key.pfx bad
echo mine | tee mine.pem mine.cert > mine-crt.pem
for run in "pfx-to-pem site.pfx mine" "pfx-to-cert site.pfx mine" "split want.bundle mine" "pem-to-der leaf.crt mine.pem" \
  "der-to-pem cert.der mine.pem" "pem-to-p7b leaf.crt mine.pem" "p7b-to-pem certs.p7b mine.pem"; do
  # shellcheck disable=SC2086 # $run is several arguments
  refuses "already exists" "$cc" $run
done
refuses "wrong password" env CERT_PASSWORD=nope "$cc" pfx-to-pem site.pfx bad
refuses "no password" env -u CERT_PASSWORD "$cc" pfx-to-pem site.pfx bad
refuses "Usage" "$cc" haproxy leaf.crt
# Display names can hold ð and í, which openssl prints as bytes that are not UTF-8.
name='Skírteini ð'
case "$(openssl version)" in LibreSSL*) name=$'Sk\355rteini \360' ;; esac # it takes the name byte by byte
openssl pkcs12 -export -in leaf.crt -inkey leaf.key -certfile chain.crt -name "$name" -passout env:CERT_PASSWORD -out named.pfx
openssl pkcs12 -in named.pfx -nokeys -passin env:CERT_PASSWORD 2> /dev/null | LC_ALL=C grep $'Sk\355rteini \360' > /dev/null || fail "named.pfx has the wrong name"
LC_ALL=en_US.UTF-8 "$cc" pfx-to-pem named.pfx named
same named-crt.pem want.crt "reads a PFX with letters like ð in its display name"

[ -z "$(find . -name 'bad*')" ] || fail "a failed run left output behind"
echo "All tests passed"
