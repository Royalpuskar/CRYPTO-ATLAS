# CRYPTO-ATLAS

A local inventory tool for X.509 certificates and public keys. It reports certificate identity, expiry, SHA-256 fingerprints, and public-key size where OpenSSL can parse them. Private-key-looking files are skipped and never printed.

## Run

Requires Python 3.10+. Install OpenSSL for certificate and key parsing.

```sh
python3 crypto_atlas.py /path/to/repository
python3 crypto_atlas.py /path/to/repository --json > crypto-inventory.json
```

The scanner is local-only and does not query network services. It is not a certificate-management system or a complete asset-discovery tool. Keep backups of your inventory output and review permissions on source directories before scanning.
