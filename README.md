# cert-convert

Converts certificates between PEM, PFX and HAProxy bundles. One bash script that needs only `openssl`.

```bash
# PFX to PEM: writes example.com-crt.pem and example.com-key.pem
./cert-convert pfx-to-pem example.com.pfx example.com

# PFX to a .cert and .key pair: writes example.com.cert and example.com.key
./cert-convert pfx-to-cert example.com.pfx example.com

# PEM to PFX, with the CA's chain file if it came separately
./cert-convert pem-to-pfx example.com.crt example.com.key example.com.pfx example.com.ca-bundle

# HAProxy bundle: certificate, chain and key in one file
./cert-convert haproxy fullchain.pem privkey.pem example.com.pem
```

- Input certificates and keys can have any extension (`.cert`, `.crt`, `.key`, `.pem`) as long as they are PEM text.
- It stops if the key does not belong to the certificate.
- It puts the certificate first and its issuers after it, whatever order they came in.
- It will not overwrite a file unless you put `-f` before the command.
- It asks for the PFX password. For unattended use, set `CERT_PASSWORD` instead.
- Private keys in PEM output are **not encrypted**. Every output file gets mode 600.

PFX files use your `openssl` version's default encryption. OpenSSL 3 uses AES-256,
which Windows versions before Server 2019 may refuse to import.

Run the tests with `./test.sh`.
