# Wendy Net on Wendy Lite

Wendy Net lets an enrolled Lite device join other devices in the same tenant,
provide management and application services across the mesh, and discover
services without being on the same physical LAN. Devices with PSRAM can also
forward traffic between peers. The smaller ESP32-C6 profile connects through
one neighbour and does not forward traffic for other devices.

Wendy Net is **on by default** when the firmware supports a carrier. It joins
after enrollment when a peer is reachable. ESP32-C6 defaults to Wi-Fi when
available. Multi-carrier profiles enable Wi-Fi, BLE and ESP-NOW wherever the
firmware supports them. Saved carrier choices take precedence.

Devices automatically reuse known certificate authorities during connection
setup. Only the leaf and missing intermediates need transmitting; no manual
certificate configuration is needed. New or changed issuing authorities can
make setup take longer, especially over Bluetooth.

## Choose a firmware profile

The release catalog includes these profiles with Wendy Net and WASM support:

| Profile | Required hardware | Guest linear-memory ceiling | Mesh memory ceiling | Mesh connections |
| --- | --- | --- | --- | --- |
| `esp32c5_net_psram` | ESP32-C5, 8 MiB flash and 8 MiB quad PSRAM | 5 MiB | 2 MiB total, PSRAM preferred | Up to 8 total, including at most 3 BLE |
| `esp32c6_net` | ESP32-C6, 8 MiB flash | 64 KiB | 160 KiB internal RAM | One connection over BLE, Wi-Fi or ESP-NOW |

Memory ceilings bound allocations; they are not reserved when mesh is off or
preallocated in full when it starts. Radio and internal-memory availability can
limit the number of connections below the configured maximum. C5 stores mesh
state in PSRAM, but task stacks and radio allocations still need internal RAM.
Guest runtime metadata and networking also need RAM beyond the linear-memory
ceiling. Both profiles
support bytecode and target AOT/XIP guests. Generic native-only catalog profiles
do not gain WASM support by enabling mesh at runtime.

For a source build, use the matching board argument file and a fresh
configuration. For example, build the C5 profile with:

```sh
idf.py -B build/c5-net -D SDKCONFIG=build/c5-net/sdkconfig \
  @boards/esp32c5_net_psram.cfg set-target esp32c5
idf.py -B build/c5-net -D SDKCONFIG=build/c5-net/sdkconfig build
```

For C6, use `boards/esp32c6_net.cfg`, target `esp32c6`, and a separate build
and sdkconfig path. The argument files select the mesh, WASM and 8 MiB partition
defaults together. Flash and PSRAM settings must match the physical module.

For a native C6 endpoint in a mesh with both P-256 and ML-DSA trust
anchors, use the source profile `boards/esp32c6_net_native.cfg` with target
`esp32c6`. It enables ML-DSA verification and raises the mesh allocation
ceiling to 240 KiB. A viewer can need two authenticated connections at
once, one to relay the graph and another to report local links. This
profile retains the single-neighbour limit and the 8 MiB mesh flash layout.
It leaves the WASM runtime and Cloud enrollment disabled. Use an already
enrolled device. An app-only update on a matching layout preserves the guest
partition, but the guest will not run while this image is active.

ESP32-P4 board profiles also compile both carriers, using the onboard
ESP32-C6 through ESP-Hosted. Their 32 MiB PSRAM enables the multi-carrier router
with a 2 MiB mesh allocation ceiling, up to eight total links and three BLE
links. The FireBeetle native OTA profile can be built with:

```sh
idf.py -B build/p4-net -D SDKCONFIG=build/p4-net/sdkconfig \
  @boards/dfr1172_firebeetle_native.cfg set-target esp32p4
idf.py -B build/p4-net build
```

This profile supports native apps; it does not enable WASM. Use the same
enrollment and runtime carrier commands below as for a PSRAM-equipped C5.

## Configure participation

[Enroll the device over USB](cloud-enrollment.md) and, for a Wi-Fi carrier,
configure its Wi-Fi connection first. Select it through its existing management
connection; USB is useful while changing wireless settings. Replace `PORT` below
with the serial device shown by `wendy discover`.

For example, use these settings on a C5 to enable Bluetooth and Wi-Fi and
allow one more incoming Wi-Fi connection after the board has started two.

```sh
wendy net configure --device wendy-lite:PORT \
  --participate=true --ble=true --infrastructure-wifi=true \
  --wifi-outgoing-links=2 --wifi-max-links=3
wendy net status --device wendy-lite:PORT
```

A fresh PSRAM board can start two Wi-Fi connections and have four in total.
The outgoing limit counts connections the board starts. The maximum counts
incoming and outgoing connections together, including connections being set up.
All carriers share the board’s capacity. Run `wendy net status` to see the
capacity and the limits for each carrier.

The constrained C6 starts with Wi-Fi and connects to one peer at a time. To
switch back to Wi-Fi from another carrier, use the following command.

```sh
wendy net configure --device wendy-lite:PORT \
  --participate=true --ble=false --espnow=false --infrastructure-wifi=true
```

To select BLE, set `--ble=true --infrastructure-wifi=false`. If the C6 was
using ESP-NOW, include `--espnow=false` when switching to Wi-Fi or BLE.
Switching between BLE and Wi-Fi restarts the board. Reconnect after it boots
and run `wendy net status` to check the change.

Omitted settings keep their saved values. Status reports the requested and
applied settings, connection state, active links and mesh memory use. Enabled
carriers discover nearby peers automatically and authenticate them before use.

### ESP-NOW

The XIAO ESP32-S3 native profile and the C5 and C6 profiles can use ESP-NOW
v2. The FireBeetle P4 native profile uses its C6 companion with the Wendy
ESP-Hosted bridge. Enable ESP-NOW and select the same 2.4 GHz channel on the
participating devices:

```sh
wendy net configure --device wendy-lite:PORT \
  --participate=true --espnow=true --espnow-channel=11
```

On the standalone C6, also set `--ble=false --infrastructure-wifi=false` in
the same command. Its one-connection total still applies. Fresh multi-carrier
boards with ESP-NOW start with it enabled and allow two outgoing connections
and three in total. Adjust these with `--espnow-outgoing-links` and
`--espnow-max-links`, or turn ESP-NOW off with `--espnow=false`. On the
FireBeetle P4, the carrier can start once the companion confirms support and
the radio channel is available.

Set `--espnow-rate` to `1`, `2`, `6`, `12`, or `24` Mbit/s to cap the preferred
unicast PHY rate. The default is `12`. Discovery and initial connection setup
use 1 Mbit/s on every device. Once the direct peers authenticate, they use the
lower of their two preferences. An older peer or a P4 companion that lacks rate
configuration keeps the link at 1 Mbit/s. Changing the preference reconnects
ESP-NOW links so they can negotiate again.

ESP-NOW discovery broadcasts about once per second. Devices listening on the
channel can see the tenant and device identifiers in those advertisements.
Peers establish the same Wendy mutual TLS used by other carriers over a private TCP interface. An
associated Wi-Fi station and ESP-NOW share the radio channel. If the AP uses
a different channel, status shows ESP-NOW suspended until the channel matches.
If the configured AP is unreachable, ESP-NOW can start during Wi-Fi retry
backoff. Later retry scans can pause radio traffic while the TCP session stays
open. ESP-NOW error codes are firmware diagnostics and can change across builds.

Firmware with ESP-NOW reads saved settings from older firmware. Older builds
that use a separate settings record resume their previously saved configuration.
On an S3, before downgrading to firmware without native ESP-NOW,
enable a carrier the older build supports and save with ESP-NOW disabled.
Otherwise that build can reject the saved settings and disable participation.

For a FireBeetle P4 release that includes a C6 companion image, `wendy install`
checks and updates the radio over native USB after installing Wendy Lite. To
build a companion manually, use the ESP-Hosted 2.13.1 source used on the host
and activate ESP-IDF 6.0.3 before running:

```sh
tools/espnow-companion/build.sh managed_components/espressif__esp_hosted /tmp/wendy-hosted-espnow
```

Use `slave/build/network_adapter.bin` under the staging directory for
ESP-Hosted OTA. For a blank or unresponsive C6, build a complete flash image
with the bootloader and partition table, then use the board's C6 programming
pads and USB-to-TTL adapter. [DFRobot's C6 firmware update guide](https://wiki.dfrobot.com/dfr1172/docs/21646)
shows the connections and how to write the merged image at offset 0.

```sh
idf.py -C /tmp/wendy-hosted-espnow/slave merge-bin -o /tmp/network_adapter.factory.bin
```

Disable participation with:

```sh
wendy net configure --device wendy-lite:PORT --participate=false
```

Disabling stops mesh tasks and releases their allocations. Ordinary management
remains available through the device's other configured transports. The C6
profile disables Cloud connectivity; use USB or an available local or mesh
management connection. Internet sharing and borrowing are not implemented for
Lite, and the CLI rejects those settings.

## Clock and announcement lifetime

Mesh connections can start without a recent public timestamp. Their certificate
checks use the later of the device clock and a progressing local boot anchor
derived from its own provisioned certificate and saved time floor. While boot
time is uncertain, a peer leaf's `NotBefore` may be up to 24 hours ahead of that
base; chain signatures, trust, tenant, role and expiry checks still apply.
Successful trusted public-time synchronization ends this boot-uncertain grace
for the current enrollment generation; aging that timestamp does not re-enable
the grace.
This is mesh bootstrap trust, not proof of the current public time. Cloud and
direct LAN management retain their existing time checks.

Peers do not relay public timestamp requests. When an ordinary physical network
can reach the configured timestamp authority, the device can refresh signed
time directly. A BLE-only device can continue using mesh bootstrap trust without
that access.

Each receiver measures an announcement's lifetime with its own monotonic clock.
The lifetime is the signed `Expires - Issued`, at most fifteen minutes, starting
at its first acceptance. Repeated copies, including a new signature over the
same revision and body, do not restart it. A newer revision starts a new lifetime.
At expiry, the receiver removes the announcement bytes, foreign service details
and gossip copies and revokes the route authorization even if the mesh is idle.
Local application declarations remain available for the next publication;
their expired signed publication is no longer browseable.
Certificate trust remains required throughout: a trusted clock update that
reveals an expired certificate can revoke that state before its local lifetime
ends. The compact receipt is still retained for its original period.

It retains a small highest-revision/hash receipt for ten times that lifetime:
a fifteen-minute announcement leaves a receipt for 150 minutes from first
acceptance. Receipts survive neighbour changes and reconnects, so a delayed copy
from another neighbour cannot immediately restore expired state. They allocate
on demand and expire independently of the full announcement. After a receipt
expires, or after mesh is stopped or the device restarts, an old copy can be
learned for one new local lifetime if its signer still passes current certificate
checks. These receipts are not written to flash.

The signed version-4 encoding is unchanged. Older receivers still use UTC
freshness checks and may reject announcements from a booting device with an
uncertain clock. Use updated WendyOS and Lite receivers for clock-independent
bootstrap.

### Clock observations

Targets without always-lock-free atomic support omit these optional diagnostic
records. Certificate-time validation and synchronization continue normally.

Firmware logs `WN_CLOCK_OBS` followed by compact JSON with events `boot`,
`first_remote_mesh_admission` (the first admitted live foreign manifest) and
`direct_https_time_apply`. Every marker has `monotonic_us` for capture time and
`emitted_monotonic_us` for emission time. Boot values are captured at application
startup and emitted unchanged once the console buffer is ready.
Read logs soon after boot: the bounded console buffer can overwrite the record.
The `raw_utc_before_us` and `raw_utc_after_us` fields read the actual device UTC clock;
failed reads produce `null` with `raw_utc_read_error=true`. In contrast,
`certificate_base_seconds` and the `anchor_*` fields describe the local
certificate-validation clock. Topology timestamps also use that derived clock;
they are not raw UTC readings. The boot observation does not
initialize an anchor: it reports `anchor_available=false` and a zero base.

State flags describe capture time. `boot_uncertain` reports bootstrap trust
state. `fresh_tsa` means a genuine proof was younger than 300 seconds for the
current configuration; it is `null` when a bounded read cannot obtain a
consistent snapshot (`snapshot_available=false`).
`tsa_verified_this_boot` records whether a genuine proof had already been
verified during that boot, even after its freshness window ended. Direct-time
events report
`source=direct_https_signed_time` and `status=applied` or `already_sufficient`.
The latter means the raw UTC reading was already at least the signed time.
Direct-time events are capped at 16 per boot without stopping subsequent proof
processing.

These observations add no clock-setting command. Normal USB connection, device
information and log reads do not synchronize time; `SyncTime` is unsupported.
The ordinary ESP log prefix uses RTOS time, not UTC.

## Services and device capabilities

The signed device manifest contains the device's management endpoint,
capabilities and all active application services. Services share the manifest's
expiry. A change is published immediately when possible, with further changes
batched to at most one publication per second. Unchanged devices refresh the
manifest every five minutes with a fifteen-minute lifetime. Browsing shows
services only while their owner has a usable mesh route and a verified manifest
whose local lifetime has not expired.

WendyCom management and SensorLink use an encrypted connection to the destination
device. WendyCom does not add another TLS connection inside that connection.
`caps=sensors` indicates SensorLink support; available channels still come from
the device's SensorLink manifest and depend on its firmware and sensor providers.
Publishing a guest service does not automatically create a SensorLink channel.

Wi-Fi mesh connections use TCP with TLS; BLE uses TLS over L2CAP. WendyOS peers
also support Lite's TCP transport alongside their normal QUIC connections.
Authentication and destination encryption apply across intermediate routers.

### Connect a XIAO S3 relay over USB

Use the native USB port on an enrolled XIAO S3 with the USB mesh carrier
enabled in its firmware. The source-build profile is
`boards/seeed_xiao_esp32s3_usb_relay.cfg`. Match the flash layout and PSRAM
settings to your module.

Plug the relay into a participating WendyOS host or a laptop signed in to the
same organization. On the laptop, run `wendy net connect`. Check
`wendy net topology --local-cli` on the laptop or `wendy net topology --device
<host>` on WendyOS for an authenticated `lite-usb` peer. A remote camera reached
over ESP-NOW keeps its own identity. Select that camera from
`wendy discover --type mesh` to list or stream its channels. The XIAO camera
serves one video subscriber per channel and accepts a concurrent management
connection.

## Guest applications and small-device limits

Guests can publish TCP/UDP listeners and browse remote services using the
[guest networking API](../components/wendy_net/README.md). Service declarations
are part of the device manifest, rather than separately signed records.
The C replay helper and Swift `Services` API keep desired declarations in guest
memory and replay them when mesh becomes available again. No host service
registry survives mesh off/on. Replaying a declaration does not preserve an
old socket: applications must also handle closed connections and listeners.
Small synchronous guests can use the socket imports without async Swift.

C5 retains bounded full manifests, certificate data and service details in RAM.
C6 instead keeps small verified endpoint summaries, up to 64 allocated on demand,
and a limited key cache. Compact expiry receipts are separate from those active
summaries and grow with the origins observed within their retention periods.
All of this state shares the configured mesh memory limit; allocation pressure
can refuse a new record without erasing an existing receipt. C6 scans and
connects out to an authenticated neighbour,
which supplies its next hop. Large manifests, busy handshakes or cache pressure
can make remote browsing and outgoing service connections temporarily unavailable.
Incoming mesh management and SensorLink share one client slot, alongside one guest
flow in each direction. Applications should close idle connections and retry
resource-unavailable results.

Constrained native management negotiates the ordinary WendyCom ALPN and exchanges
full certificate presentations. It declines optional cached-issuer hints so that
signature verification has headroom within the mesh memory limit. Certificate,
identity and trust checks remain the same.

These slot counts bound admission; they do not guarantee memory for every
combination of guest traffic and a new TLS exchange. A cold full-chain exchange
needs temporary certificate and record-buffer headroom. On C6, a new management
or SensorLink connection can therefore be unavailable while a guest is active,
even with a free client slot. Warm exchanges also depend on available headroom.

USB remains a physical management option for inspecting status or reading
SensorLink samples without creating another TLS session. Network connections
retain their ordinary certificate validation, protocol versions and configured
resource bounds. USB reports the connected board's identity; it does not provide
the authenticated network-peer proof of an mTLS connection.

Learned peer records, keys, services and packet queues stay in RAM. Flash holds
the device's own enrollment material, explicit management settings and
once-per-boot publication/time metadata, rather than other peers' changing data.
