# Dependency patches

Firmware and host tests use these pinned dependencies:

| Dependency | Commit |
| --- | --- |
| [esp-pqc](https://github.com/espressif/esp-pqc) | `37953195672cbc7502b06fc845fc9219627f31fd` |
| [Espressif mbedTLS](https://github.com/espressif/mbedtls) | `3deef6a6ef81952c9468419fccd543f9caaebdb6` |
| [Espressif liboqs](https://github.com/espressif/liboqs) | `d9459ff25b8fd6181189ef3ace0e86f206d64dd8` |

[Espressif describes esp-pqc as experimental and intended for evaluation](https://github.com/espressif/esp-pqc/blob/37953195672cbc7502b06fc845fc9219627f31fd/README.md).
These patches and tests do not change that status. Device heap use, crypto latency
and the complete enrollment and relay flow still need physical-board validation.

The esp-pqc patches live in `components/wendy_pki/patches/` so that apps fetching
Wendy components over git receive them. `components/wendy_pki/idf_component.yml`
is the only esp-pqc pin. The firmware, the samples and these apps get esp-pqc
through the component manager. The PKI host tests read the revision from the same
file. Update the table above when the revision changes.

Each dependency patch lives in the component that needs it, so native apps that
fetch that component over git get it too:

| Patches | Applied by |
| --- | --- |
| `components/wendy_pki/patches/esp-pqc-*.patch` | wendy_pki, when `CONFIG_MBEDTLS_USE_BUNDLED_PQC` is set |
| `components/wendy_ble/patches/idf-nimble-*.patch` | wendy_ble, when `CONFIG_BT_NIMBLE_ENABLED` is set |
| `components/wendy_wasm/patches/wamr-*.patch` | wendy_wasm, when WAMR is in the build |
| `components/wendy_core/patches/idf-spi-flash-spm-stack.patch` | wendy_core, on dual-core ESP32-P4 flash builds |

The `mosaico-*.patch` files in this directory are used only by
`samples/mosaico_dashboard`.

`components/wendy_pki/cmake/pqc_patches.cmake` holds the shared helpers. They
copy a dependency into the build directory and apply the patches there. Each
component's `project_include.cmake` defers its patch step to the end of the
project's top-level CMakeLists.txt, so no project needs to call anything. The
downloaded components and the ESP-IDF checkout stay unchanged. Configuration
fails if a patch no longer applies. Mbed TLS, its PSA libraries and the IDF
adapter all use the copied headers and sources so their private structures
agree. Review and retest each patch when updating a dependency.

Patch application ignores inherited `GIT_DIR` and `GIT_WORK_TREE` and stops Git
repository discovery at the copied tree's parent. Without this isolation, an
in-checkout build can report successful patch application while skipping every
file. That produces firmware without the CA-verification and TLS-fragmentation
fixes below. The `dependency_patches_in_checkout` host test checks application
and reconfiguration inside a Git checkout, and verifies that the original
dependency stays unchanged.

## ESP32-P4 cache-safe stacks

ESP-IDF 6.0.3 can allocate a task stack from the P4's internal SPM heap, but
its cache-disable stack check only accepts DRAM and optional RTC RAM. This
causes a startup assertion/reset when an SPM-backed task accesses flash.
The backport is Espressif's three-line correction from
[7a2d687f](https://github.com/espressif/esp-idf/commit/7a2d687f539b6a8704b57307ed39e6c17ac05ebc)
([IDFGH-18199](https://github.com/espressif/esp-idf/issues/19020)). It accepts
SPM without permitting external RAM stacks or disabling the assertion.

`wendy_core` redirects only `cache_utils.c` to a build-local patched copy,
preserving IDF's per-source compiler options. Stock firmware and native apps
receive the fix automatically. An IDF already containing this exact correction
is left unchanged; an incompatible source layout fails configuration for review.
No task-stack size or heap-allocation settings are changed.

## TLS certificate transmission

`esp-pqc-mbedtls-tls13-certificate-fragmentation.patch` lets TLS 1.3 clients and
servers send certificate messages larger than one record. It tracks the plaintext
offset, hashes each fragment once and resumes after retry responses only after
the previous ciphertext has flushed. Fragment sizes use the configured record
limit. Resuming a client certificate does not reset the traffic sequence counter.
The patch also corrects an ML-DSA-65 key-type enum used where a signature enum is
required.

The host TLS tests send chains larger than 16 KiB through socket and callback
stream adapters. They force 512-byte writes and retry responses, and check both
client and server certificate transmission. The CA compatibility patch below
allows incoming handshake messages up to 32 KiB; truncated and oversized
messages must fail. Individual TLS records remain limited to 16 KiB.

`CONFIG_MBEDTLS_DYNAMIC_BUFFER` must remain disabled. ESP-IDF 6.0.3 allocates a
dynamic receive buffer from the first TLS record's size, while this mbedTLS fork
uses the configured buffer limit during fragmented handshake reassembly. The
project rejects that incompatible configuration before compilation.

## ML-DSA-87 CA compatibility

`esp-pqc-mbedtls-mldsa87-ca.patch` adds pure ML-DSA-87 public-key parsing and
X.509 signature verification. It verifies the complete certificate TBS bytes
through liboqs and rejects AlgorithmIdentifier parameters. It adds no TLS
signature scheme or private-key support. Wendy's certificate policy permits
ML-DSA-87 keys only on CA certificates, preserving P-256 device keys and
ML-DSA-65 operator keys.

The existing PKI uses ML-DSA-87 roots and intermediates above ML-DSA-65 issuers.
These chains exceed one TLS record. The patch reserves 32 KiB of additional
receive-buffer space for in-place handshake reassembly, including a final
record that also carries the next message. It rejects a declared handshake
length above 32 KiB before collecting fragments. Record-size checks stay at
16 KiB. Fixed buffers are still required.

The firmware selects `CONFIG_MBEDTLS_DEFAULT_MEM_ALLOC` so boards with PSRAM
can allocate these large buffers through their normal PSRAM-aware heap policy.
Keeping mbedTLS on internal-only RAM can exhaust memory during TLS setup while
sensor and networking tasks are running.

`esp-pqc-liboqs-mldsa87.patch` uses the same ESP Keccak adapter and heap-backed
temporary allocations as the ML-DSA-65 integration. The firmware builds the
ML-DSA-87 reference implementation for verification only; signing and key
generation return errors. Host tests cover mixed CA chains, invalid signatures,
unsupported operator keys, and the TLS signature schemes advertised by servers.

## Host crypto headers

`esp-pqc-mbedtls4-private-headers.patch` keeps the public `bignum.h` and `ecp.h`
includes only for ESP-IDF builds, where those port headers declare hardware
accelerator functions. Host builds use the private headers already included by
the sources. The host CMake configuration also shares the ML-DSA-65 and X.509
definitions with every PSA object library so the key layout and OQS verifier
match the TLS library.

## WAMR on ESP-IDF 6

`wamr-idf6-platform.patch` applies to `espressif/wasm-micro-runtime` 2.4.0~1.
It includes `sys/stat.h` explicitly and declares WAMR's existing `renameat` stub.
When IDF memory protection
removes `MALLOC_CAP_EXEC`, executable-memory requests return `NULL` without an
allocation. Normal interpreter allocations and platforms that permit executable
heap memory retain their previous behavior. The patch does not disable memory
protection or substitute writable memory for executable memory.

Native builds exclude the optional WAMR runtime. Its registry dependencies are
enabled only with `CONFIG_WENDY_CORE_WASM_APP_SUPPORT`, through
`boards/wasm.defaults`. That option and the manifest rules exclude ESP32-C61 and
ESP32-S31, which the pinned WAMR release does not support.

The WAMR patches live in `components/wendy_wasm/patches/`.
`wendy_patch_wamr()` in `components/wendy_wasm/cmake/wamr_patches.cmake` builds
a copy under `wendy_patched/wamr`.

## NimBLE CoC ownership and finite resource pressure

The `idf-nimble-*.patch` files in `components/wendy_ble/patches/` apply in the
order listed by `wendy_patch_nimble()` (`components/wendy_ble/cmake/nimble_patches.cmake`)
to ESP-IDF **6.0.3**'s NimBLE host; the `-idf61` variant replaces the credit
refill patch on 6.1. Every project that builds wendy_ble with NimBLE, the
firmware and native apps alike, compiles a copy under `wendy_patched/nimble_host`;
the installed SDK stays unchanged.

Configuration fails when the patches do not match the NimBLE host, for example
with ESP-IDF 6.2 development code. A project that must use such an ESP-IDF sets
`CONFIG_WENDY_BLE_PATCH_NIMBLE=n` and builds the unpatched host, without these
fixes. `samples/mosaico_dashboard` does this today. The build accepts this
option only with an ESP-IDF development build (`IDF_VER` `v<major>.<minor>-dev...`
or a bare commit hash). A release, a beta or a release candidate fails
configuration, so no project can adopt a released ESP-IDF before the patches
are ported to it.

- Crossed disconnect retires a matching local close procedure before freeing
  its channel. Timeout completion checks live connection membership.
- Credit retry retains intent when ordinary signaling mbufs are busy and counts
  credits only after HCI or the connection's existing TX queue accepts the PDU.
  The shared host timer retries at 10 ms intervals.
- The deferred credit window follows the currently armed contiguous RX buffers
  when multiple receive slots are configured.
- Queued ACL retry retains the exact unsent bytes until transport acceptance,
  preserves first/continuation boundaries, and uses the existing host timer and
  fragment pool to resume after finite allocation pressure.

Run the portable SDK behavior and CMake registration tests with:

```sh
cmake -S cmake/tests -B build/nimble-tests \
  -DWENDY_TEST_IDF_PATH="$IDF_PATH" -DWENDY_TEST_SANITIZE=ON
ctest --test-dir build/nimble-tests --output-on-failure
```

The fixtures compile actual functions extracted from a private patched SDK copy.
They cover one/two RX slots, deferred grants after short SDUs, simultaneous close,
queued byte order, packet boundaries and resource release. They require no native
adapter, firmware application, network service or hardware. For an optional whole
SDK host compilation check, set `WENDY_TEST_COMPILE_COMMANDS` to an existing
ESP-IDF firmware `compile_commands.json` for the same SDK and installed toolchain.
That check reads the saved flags and generated headers, writes compiler output to
a temporary directory, and does not build or link firmware.
