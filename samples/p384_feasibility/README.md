# P-384 feasibility on Wendy Lite

This offline sample runs P-256/SHA-256 and P-384/SHA-384 in the same image.
It links the repository's `wendy_pki` component, including its startup allocator,
PSA key storage and patched esp-pqc mbedTLS. It targets an ESP32-C5-DevKitC-1
with 8 MiB flash and 8 MiB PSRAM and ESP-IDF v6.0.3.

## Reproduce

Activate ESP-IDF v6.0.3 and run these commands from this directory. Building
generates new public fixtures with the IDF Python environment's `cryptography`
package. The issuer, operator and grant signing keys are ephemeral.

```sh
idf.py -DIDF_TARGET=esp32c5 build
python vectors.py verify c5-run.txt
```

The second command independently verifies the saved run without a board.
It checks both CSR signatures, curve names, digests and subjects, then uses
the CSR keys to verify four independently reconstructed messages per curve.

For a **dedicated test board**, set PORT to its USB Serial/JTAG port. Full
flash writes the bootloader, partition table and application. It can replace
an existing installation. Use an expendable board or back up and restore
the relevant flash regions separately. The sample does not select OTA slots.

```sh
idf.py -p "$PORT" flash
python vectors.py verify fresh.txt --port "$PORT"
```

The capture command requires a new filename. If it missed the beginning,
press reset while it is listening. Allow up to 90 seconds. Success requires
`ECC PASS` from the board and two host PASS lines. Only public CSRs and
signatures are logged. No eFuse programming, network or enrollment is involved.

## What the demo exercises

- Generate an exportable signing key, serialize into Wendy's 256-byte SEC1
  buffer, release the original key and reload from RAM. For P-384, compare
  the original public point with the reloaded key's SPKI. Write a PEM CSR,
  parse it, check the key pair and verify its signature.
- Validate a host-issued test leaf against its CA using a fixed test clock.
  Reject an unrelated CA. Verify the host's operator manifest with the leaf
  and reject the same signature with a different key.
- Verify a host-signed grant with an uncompressed public point and raw
  `r || s` signature. Keep the five SHA-256 bindings. The wider record uses
  test magic `DEMO` and exercises only the signature operation.
- Sign and verify representative CBOR data under the actual manifest,
  service and inventory domains and a TLS 1.3 client CertificateVerify input
  with a synthetic SHA-256 transcript hash. Reject modified digests and
  truncated DER signatures. Check agreement between two fresh ECDH key pairs.

P-256 also exercises production key generation, mesh and operator verifiers
and WLG3 verification. P-384 uses the equivalent PSA and mbedTLS operations
in the sample. Production certificate policy, grant framing, mesh worker
dispatch and the 80-byte signature buffers still need migration. The test
does not establish full TLS, PKI service, NVS migration or peer interoperability.

## Measured on the C5

[Saved serial output](c5-run.txt) from ESP32-C5HR8 revision 1.2 at 240 MHz,
80 MHz PSRAM, ESP-IDF v6.0.3, esp-pqc `37953195672cbc7502b06fc845fc9219627f31fd`.
The combined application image was 329,376 bytes. Hybrid X25519MLKEM768
was enabled. The test uses exportable keys without dedicated eFuse signing.

| Measurement | P-256 | P-384 |
| --- | ---: | ---: |
| Sign p50 / p95 (ms) | 23.711 / 23.763 | 60.743 / 60.840 |
| Verify p50 / p95 (ms) | 45.134 / 45.184 | 117.804 / 117.888 |
| Key generation and export (ms) | 13.458 | 75.873 |
| CSR creation (ms) | 24.824 | 61.654 |
| Certificate chain verification (ms) | 46.216 | 118.658 |
| Two ECDH derivations (ms) | 24.384 | 75.292 |
| Private key DER (bytes) | 121 | 167 |
| Public key SPKI (bytes) | 91 | 120 |
| CSR DER (bytes) | 209 | 273 |
| Observed DER signatures (bytes) | 70–72 | 102–104 |
| Raw grant signature (bytes) | 64 | 96 |
| Worker stack used (bytes) | 5,736 | 5,288 |
| Additional internal heap high-water estimate (bytes) | 972 | 332 |
| Additional PSRAM high-water estimate (bytes) | 4,596 | 3,984 |
| Free heap change across benchmark (bytes) | 0 | 0 |

Signing and verification use 100 distinct precomputed digests per curve after
warm-up, with nearest-rank percentiles. Timings exclude hashing, logging and
the delay between pairs. Other operations were measured once. The P-384
key timing includes an extra public point export to check the DER round trip.

Each curve runs in a fresh 10,240-byte task matching the default Wendy Net
crypto worker stack budget. Both fit. Heap estimates use local minima across
heap regions during each suite, excluding task creation and static buffers.
P-256 runs first and shares library state with P-384, so these figures cannot
establish which curve needs less memory. The wider signatures and roughly
2.6× signing and verification latency are the main integration constraints.
