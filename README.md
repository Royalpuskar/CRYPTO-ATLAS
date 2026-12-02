# CRYPTO-ATLAS

Inventory local X.509 certificates and public keys, then optionally apply a deterministic expiry window that can gate CI. The inventory reports certificate identity, expiry, SHA-256 fingerprints, and public-key size where OpenSSL can parse them. Private-key-looking files are skipped and never printed.

## Run

Requires Python 3.10+. Install OpenSSL for certificate and key parsing.

```sh
python3 crypto_atlas.py /path/to/repository
python3 crypto_atlas.py /path/to/repository --json > crypto-inventory.json
python3 crypto_atlas.py /path/to/repository --warn-expiring-days 30 --json
python3 crypto_atlas.py /path/to/repository --warn-expiring-days 30 --fail-on-findings
```

## Expiry policy and exit status

`--warn-expiring-days N` adds an `expiryPolicy` section to the inventory. It reports expired certificates, certificates expiring within the inclusive UTC-day window, and certificates whose expiry text cannot be parsed. The report includes the UTC evaluation timestamp and rounded-up days remaining so a result can be interpreted against one clock snapshot. `N` must be an integer from 0 through 3650. This option is off by default and leaves the original inventory behavior unchanged.

`--fail-on-findings` returns process status 2 when any selected policy finding exists, including an unknown expiry. It requires `--warn-expiring-days`; without that gate, findings are informational and the process returns 0. This makes the tool usable in a CI job while keeping the policy threshold explicit. JSON output contains the same finding records as text output.

## Scope and safety

CRYPTO-ATLAS inventories certificate and public-key files and applies a local expiry policy. It does not inspect source-code crypto usage or discover network endpoints. It does not build or validate trust chains, renew certificates, contact network services, or read private-key material into its output. Unparseable expiry is reported as unknown only when the policy option is enabled. The scanner is not a certificate-management system, complete asset-discovery tool, compliance certification, or substitute for a security review. Review permissions on source directories before scanning and protect exported inventory reports.

## Validation

Run `python3 -m unittest -v`. The tests cover UTC boundary inclusion, expiry and parse failures, day rounding, input bounds, filtering unrelated files, skipping private-key-looking files, JSON policy output, and CI exit behavior. GitHub Actions runs the standard-library test suite on Python 3.10 and 3.12. These are functional tests, not a security benchmark.

© 2026 Puskar (Royalpuskar). No license grant is implied unless a `LICENSE` file is present.

