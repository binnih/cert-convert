# cert-convert

Converts certificates between PEM, PFX, DER, P7B and HAProxy bundles. One bash script that needs only `openssl`.

```bash
# PFX to PEM: writes example.com-crt.pem and example.com-key.pem
./cert-convert pfx-to-pem example.com.pfx example.com

# PFX to a .cert and .key pair: writes example.com.cert and example.com.key
./cert-convert pfx-to-cert example.com.pfx example.com

# PEM to PFX, with the CA's chain file if it came separately
./cert-convert pem-to-pfx example.com.crt example.com.key example.com.pfx example.com.ca-bundle

# HAProxy bundle: certificate, chain and key in one file
./cert-convert haproxy fullchain.pem privkey.pem example.com.pem

# HAProxy bundle back to a .cert and .key pair
./cert-convert split example.com.pem example.com

# DER (binary), one certificate or one key per file
./cert-convert pem-to-der example.com.cert example.com.der
./cert-convert der-to-pem example.com.der example.com.pem

# P7B, certificates only: the format cannot hold a private key
./cert-convert pem-to-p7b example.com.cert example.com.p7b
./cert-convert p7b-to-pem example.com.p7b certs.pem
```

- Input certificates and keys can have any extension (`.cert`, `.crt`, `.key`, `.pem`) as long as they are PEM text.
  Convert DER and P7B files to PEM first.
- It stops if the key does not belong to the certificate, or if any certificate in the input is damaged.
- It puts the certificate first and its issuers after it, whatever order they came in.
  If several certificates fit the key, as after a renewal that kept it, it takes the newest one that is valid now.
  The first file goes first: it uses a certificate from the chain file only if the first file has none for the key.
  P7B and DER conversions have no key to identify the certificate, so they keep the order of the input.
- It will not overwrite a file unless you put `-f` before the command. Even then it refuses to replace a link or a device.
  The new file keeps the owner, permissions and `setfacl` rules of the old one, so check that an old key file is not open to everyone.
  A file that gets a private key for the first time becomes readable by its owner only.
  Only root can keep another user as the owner. It warns when it could not.
- It asks for the PFX password. For unattended use, set `CERT_PASSWORD` instead.
- The `openssl` that comes with macOS (LibreSSL) cannot use letters like ð or é in a PFX password. Install OpenSSL for that.
- Private keys in PEM and DER output are **not encrypted**. A new output file gets mode 600, so only you can read it.
  If HAProxy does not start as root, let its group read the bundle once: `chgrp haproxy example.com.pem && chmod 640 example.com.pem`.

Windows versions before Windows 11 and Server 2019 [reject AES-256 PFX files](https://learn.microsoft.com/en-us/troubleshoot/windows-server/certificates-and-public-key-infrastructure-pki/cannot-import-aes256-sha256-encrypted-pfx-certificate),
which is what this script makes, with a misleading "wrong password" error. Keychain in
[macOS 14 is reported to do the same](https://developer.apple.com/forums/thread/810723). For those, put
`--old-windows` before the command. It uses weaker encryption, so leave it off otherwise:

```bash
./cert-convert --old-windows pem-to-pfx example.com.crt example.com.key example.com.pfx
```

Run the tests with `./test.sh`. GitHub runs them on every change, on Linux and macOS. It also imports normal and `--old-windows` PFX files, made with
OpenSSL and with the LibreSSL in macOS, into Windows Server 2022 and 2025 and uses the private keys. It has no older Windows, so `--old-windows` is untested on the versions it is for.
