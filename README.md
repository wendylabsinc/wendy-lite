# Wendy Lite

Wendy Lite runs applications on ESP32 microcontrollers. Native applications use C/C++ and ESP-IDF. Optional WebAssembly support runs applications compiled from Swift, Rust, C/C++, AssemblyScript or WAT.

The Wendy host firmware exposes a comprehensive set of hardware APIs through WASM imports — GPIO, I2C, SPI, UART, RMT, NeoPixel, BLE, WiFi, sockets, TLS, USB, NVS storage, timers, and OpenTelemetry.

Wendy Lite also supports native applications, written in C and C++ and built using the ESP-IDF tools and API.

Build with ESP-IDF 6.0.3, or ESP-IDF 6.1 for the ESP32-S31 preview target.
The component manager fetches the pinned esp-pqc component, which supplies
mbedTLS 4, ML-DSA-65 operator identities, and ML-DSA-65/87 CA verification;
P-256 device keys remain supported.
CI uses `espressif/idf:v6.0.3` for existing targets and `espressif/idf:v6.1`
for ESP32-S31. To build ESP32-C6 with the same container:

```sh
docker run --rm -v "$PWD:/project" -w /project espressif/idf:v6.0.3 \
  idf.py -B build-idf6 -D SDKCONFIG=sdkconfig.idf6 \
  -D SDKCONFIG_DEFAULTS=sdkconfig.defaults -D IDF_TARGET=esp32c6 build
```

Use a fresh build directory and configuration when upgrading from ESP-IDF 5.

For an opt-in C5/S3 PSRAM networking experiment, see the
[network throughput qualification profile](docs/network-throughput-profile.md).

[Wendy Net](docs/wendy-net.md) connects enrolled Lite devices to other devices
and services in the same tenant over Wi-Fi or BLE. Firmware with a supported
carrier enables Wendy Net by default.
C5 devices with PSRAM can route traffic between several peers; smaller C6 devices
use one BLE or Wi-Fi connection through a neighbour. Applications can publish
and browse mesh services, and existing management and SensorLink operations can
use mesh connections. The XIAO ESP32S3, ESP32-S31 Korvo-1 and Mosaico profiles
also include this interface alongside their physical sensors and management.
ESP32-P4 board profiles include both carriers through their ESP-Hosted C6
radio, with mesh state in PSRAM.

## Optional WASM support

Firmware builds omit the WASM runtime by default. To enable it on a supported
board, append `boards/wasm.defaults` after the base and board defaults in
`SDKCONFIG_DEFAULTS` before configuring a fresh build. For example, on ESP32-C6:

```sh
idf.py -D 'SDKCONFIG_DEFAULTS=sdkconfig.defaults;boards/wasm.defaults' set-target esp32c6
idf.py build
```

`boards/esp32c5_generic.cfg`, `boards/esp32c6_generic.cfg`,
`boards/esp32s3_generic.cfg`, `boards/dfr1172_firebeetle.cfg` and
`boards/waveshare_lcd_4b.cfg` include `boards/wasm.defaults`. A bare
`idf.py set-target <target>` builds without WASM.

Existing `sdkconfig` files retain their choices. Configure a fresh build to pick
up the new defaults, including disabled WASM callbacks and host API exports.
ESP32-C61 and ESP32-S31 have no supported WASM runtime. Disabling
WASM does not change partition layouts or reclaim existing WASM data partitions.

The firmware catalog publishes native OTA variants: generic ESP32-C5,
ESP32-C6, ESP32-C61, ESP32-S3 and preview ESP32-S31, plus Seeed XIAO ESP32S3,
M5Stack StampS3 and ESP32-S31-Korvo-1 V1.1.
The `esp32c5_net_psram` and `esp32c6_net` catalog variants include Wendy Net
and WASM support. Other legacy WASM-layout images, including ESP32-P4 images,
are available only as manual builds.

Each `boards` entry in `catalog.json` has `cloud_enrollment`: `true` when the image
supports Wendy Cloud enrollment (`CONFIG_WENDY_PKI`, `CONFIG_WENDY_CLOUD` and
`CONFIG_WENDY_WIFI_ENABLED` all on), `false` when it does not. The build checks the
value against the built configuration.

## Optional Bluetooth support

Bluetooth is enabled by default. PKI-enrolled boards advertise their identity
and accept same-tenant operators over TLS 1.3 on BLE L2CAP. Interactive
`wendy discover` reads the GATT identity service to list these boards, including
when Wi-Fi is unavailable. Enrollment itself still requires USB.

To omit the BLE transport and its controller/host
stack, append `boards/no-ble.defaults` last, after any board or WASM defaults:

```sh
idf.py -B build-no-ble -D SDKCONFIG=sdkconfig.no-ble \
  -D 'SDKCONFIG_DEFAULTS=sdkconfig.defaults;boards/no-ble.defaults' set-target esp32c6
idf.py -B build-no-ble -D SDKCONFIG=sdkconfig.no-ble build
```

Use a new sdkconfig filename, or disable `Component config > Bluetooth` in
`idf.py menuconfig` for an existing configuration. Defaults do not override an
existing sdkconfig. Disabling only the WendyCom BLE transport does not disable
the entire Bluetooth stack.

USB and Wi-Fi remain available, including Cloud access when enabled. The board
will not advertise or accept connections over BLE, and WASM BLE exports are
unavailable. The profile can be combined with `boards/wasm.defaults`; put
`boards/no-ble.defaults` last.

### Boards without PSRAM

A board without PSRAM enrolls on the P-256 certificate chain and runs Wi-Fi,
TLS and Bluetooth in internal RAM alone. Each TLS handshake, such as a
SensorLink gateway or the Cloud broker connecting, needs a large block for a
short time. With Bluetooth on, a busy board can fail those handshakes with
`tls=-141` (out of memory).

Choose the trade-off for the board's role. A sensor that is reached over
Wi-Fi should append `boards/no-ble.defaults`; it then cannot be discovered or
reached over BLE. A board that must stay reachable over BLE keeps Bluetooth
and accepts fewer simultaneous TLS connections. At boot the firmware logs
`Bluetooth built in: yes` or `Bluetooth built in: no` with its free internal
heap, and warns when Bluetooth is compiled in on a board without PSRAM.

## Supported Hardware

Targets:

- ESP32-C5
- ESP32-C6
- ESP32-C61
- ESP32-P4
- ESP32-S3
- ESP32-S31 (preview)

Boards:

- DFRobot FireBeetle 2 ESP32-P4 (DFR1172)
- Espressif ESP32-C5-DevKitC-1 N8R8
- Espressif ESP32-C6-DevKitC-1 N8
- Espressif ESP32-C6-DevKitM-1
- Espressif ESP32-C61-DevKitC-1
- Espressif ESP32-S3-DevKitC-1 N8
- Espressif ESP32-S31-Function-CoreBoard-1 (preview)
- Espressif ESP32-S31-Korvo-1 V1.1 (preview)
- M5Stack StampS3
- Seeed Studio XIAO ESP32S3
- Waveshare ESP32-P4-WIFI6-Touch-LCD-4B

If your board is not in the list, configure a custom board with the chip and
the flash size of your board. See
[Pick a target and a board](#pick-a-target-and-a-board) for details.

## Building the Firmware

### Pick a target and a board

`tools/configure.py` configures the build. Give it the board and the features
as `NAME=VALUE` arguments. It then:

1. calculates the configuration from [master_config.yaml](master_config.yaml);
2. writes `sdkconfig.defaults.wendy`, the only sdkconfig defaults file of the
   build;
3. checks that the active ESP-IDF has the version that the chip needs;
4. runs `idf.py set-target <chip>` in the repository root, with
   `-D SDKCONFIG_DEFAULTS=sdkconfig.defaults.wendy`.

`idf.py set-target` creates a new `sdkconfig`, so each run starts from a clean
configuration. To change the board or a feature, run `tools/configure.py`
again.

Activate ESP-IDF first: 6.0.3, or 6.1 for the ESP32-S31. `tools/configure.py`
does not select ESP-IDF, and it stops when the active version is not the
correct one.

For standalone native projects on Windows using the current esp-pqc pin, run
`$env:IDF_PATH = $env:IDF_PATH.Replace('\', '/')` after `export.ps1`.

```sh
tools/configure.py board=esp32c6_devkit_c_1_n8 app_type=native wendy_net=true \
  cloud_tunnel=true chain_algorithm=ecdsa_p256
idf.py build
```

#### Values

| Name | Values | Meaning |
|---|---|---|
| `board` | see [Boards](#boards) | The board. It sets the chip, the flash size, the PSRAM and some features. |
| `chip` | `esp32c5`, `esp32c6`, `esp32c61`, `esp32p4`, `esp32s3`, `esp32s31` | The target chip. Only for `board=custom`. |
| `flash_size` | `4MiB`, `8MiB`, `16MiB`, `32MiB` | The flash size. Only for `board=custom`. |
| `app_type` | `native`, `wasm` | Native apps, or WebAssembly apps (experimental). Always `native` on ESP32-C61 and ESP32-S31, and with `sensor_link_av=true`. |
| `wendy_net` | `true`, `false` | [Wendy Net](docs/wendy-net.md) mesh networking. Some boards set it. |
| `sensor_link_av` | `true`, `false` | SensorLink camera and microphone. You select it on the XIAO ESP32S3 and the FireBeetle 2. The Korvo-1 always has it. The other boards never have it. |
| `csi_camera` | `ov5647`, `imx219` | The camera module on the MIPI-CSI connector of the FireBeetle 2. Only with `sensor_link_av=true`. |
| `cloud_tunnel` | `true`, `false` | Control of the device through Wendy Cloud. |
| `chain_algorithm` | `ecdsa_p256`, `ml_dsa` | The signature algorithm of the device certificate chain: ECDSA P-256 (classical) or ML-DSA (post-quantum). On a board without PSRAM, `ml_dsa` gives a warning. |

Give each value that the board does not set. There are no default values. The
firmware stores the values that you give (`CONFIG_WENDY_BUILD_PROFILE`) and
the board (`CONFIG_WENDY_BOARD`), and the device reports them to the Wendy CLI.

#### Boards

| `board=` | Board | Chip | Flash | PSRAM |
|---|---|---|---|---|
| `esp32c5_devkit_c_1_n8r8` | Espressif ESP32-C5-DevKitC-1 N8R8 | `esp32c5` | 8 MB | 8 MB |
| `esp32c6_devkit_c_1_n8` | Espressif ESP32-C6-DevKitC-1 N8 | `esp32c6` | 8 MB | – |
| `esp32c6_devkit_m_1` | Espressif ESP32-C6-DevKitM-1 | `esp32c6` | 4 MB | – |
| `esp32c61_devkit_c_1` | Espressif ESP32-C61-DevKitC-1 | `esp32c61` | 4 MB | – |
| `esp32s3_devkit_c_1_n8` | Espressif ESP32-S3-DevKitC-1 N8 | `esp32s3` | 8 MB | – |
| `seeed_xiao` | Seeed Studio XIAO ESP32S3 | `esp32s3` | 8 MB | 8 MB |
| `m5_stamp_s3` | M5Stack StampS3 | `esp32s3` | 8 MB | – |
| `dfr1172_firebeetle_2` | DFRobot FireBeetle 2 ESP32-P4 (DFR1172) | `esp32p4` | 16 MB | 32 MB |
| `waveshare_esp32p4_lcd_4b` | Waveshare ESP32-P4-WIFI6-Touch-LCD-4B | `esp32p4` | 32 MB | 32 MB |
| `esp32s31_korvo_1` | Espressif ESP32-S31-Korvo-1 V1.1 (preview) | `esp32s31` | 16 MB | 16 MB |
| `esp32s31_function_coreboard_1` | Espressif ESP32-S31-Function-CoreBoard-1 (preview) | `esp32s31` | 16 MB | 16 MB |
| `custom` | Another board: give `chip` and `flash_size` | | | – |

For now, you cannot give the PSRAM of a `custom` board: the build uses no
PSRAM.

More examples:

```sh
# Seeed Studio XIAO ESP32S3 with the SensorLink camera and microphone
tools/configure.py board=seeed_xiao wendy_net=true sensor_link_av=true \
  cloud_tunnel=true chain_algorithm=ml_dsa

# DFRobot FireBeetle 2 ESP32-P4 with an OV5647 camera module
tools/configure.py board=dfr1172_firebeetle_2 sensor_link_av=true \
  csi_camera=ov5647 cloud_tunnel=true chain_algorithm=ml_dsa

# Waveshare ESP32-P4-WIFI6-Touch-LCD-4B with WASM apps
tools/configure.py board=waveshare_esp32p4_lcd_4b app_type=wasm \
  cloud_tunnel=true chain_algorithm=ml_dsa

# Any ESP32-S3 board with 4 MB flash
tools/configure.py board=custom chip=esp32s3 flash_size=4MiB app_type=native \
  cloud_tunnel=true chain_algorithm=ecdsa_p256
```

For the ESP32-S31 (ESP-IDF 6.1), `tools/configure.py` adds `--preview` to
`set-target`. Add `--preview` to the next `idf.py` commands too, as CI does:

```sh
tools/configure.py board=esp32s31_korvo_1 wendy_net=true cloud_tunnel=true \
  chain_algorithm=ml_dsa
idf.py --preview build
```

#### Values file

You can also put the values in a YAML file, one `name: value` per line:

```yaml
# my_board.yaml
board: seeed_xiao
app_type: native
wendy_net: true
sensor_link_av: false
cloud_tunnel: true
chain_algorithm: ml_dsa
```

```sh
tools/configure.py --values my_board.yaml
tools/configure.py --values my_board.yaml cloud_tunnel=false
```

A `NAME=VALUE` argument replaces the value of the file. `NAME=` removes it.

#### Errors and warnings

`tools/configure.py` prints the rules and the calculated values. It stops with
`error: ...` and does not run `idf.py` when:

- a value is missing. The `Missing values` list gives each value that the build
  still needs. For example, `tools/configure.py board=seeed_xiao` alone lists
  `cloud_tunnel`, `chain_algorithm`, `wendy_net`, `sensor_link_av` and
  `app_type`.
- a value is not the value that the board sets. For example,
  `board=m5_stamp_s3 wendy_net=true` gives `error: conflict on wendy_net`: the
  StampS3 has no Wendy Net.
- the combination is not allowed. For example, the FireBeetle 2 with
  `sensor_link_av=true` needs a camera module: `csi_camera=none` is not
  allowed.
- ESP-IDF is not active, or its version is not the version of the chip.

A warning does not stop the build. For example, `chain_algorithm=ml_dsa` on a
board without PSRAM prints `warning: This device does not have enough RAM to
manage ML-DSA certificates correctly. ...`. The warnings show again after the
`idf.py` output.

#### Related tools

- `tools/configurator/solve.py` takes the same arguments. It only writes
  `sdkconfig.defaults.wendy` and needs no ESP-IDF. Use it to check a
  combination (`-o <file>` writes another file).
- `tools/configurator/all_combinations.py` lists all the allowed combinations.
- [docs/configurator.md](docs/configurator.md) tells how the configurator works,
  and how to build a native app with `tools/configure.py --app`
  ([Native apps without the Wendy CLI](docs/configurator.md#native-apps-without-the-wendy-cli)).

#### Old board overlays

The `boards/*.cfg` argfiles still work
(`idf.py @boards/<name>.cfg set-target <chip>`). They read
`sdkconfig.defaults`, `sdkconfig.defaults.<chip>` and the board overlays, not
`master_config.yaml`. The firmware catalog builds still use them.

Each overlay has a `tools/configure.py` command that gives the same
`sdkconfig`.
[tools/configurator/conf_migration.yaml](tools/configurator/conf_migration.yaml)
lists them, and the
[conf-migration workflow](.github/workflows/conf-migration.yml) checks them:

| Old overlay | `tools/configure.py` arguments |
|---|---|
| `esp32c5_generic` | `board=custom chip=esp32c5 flash_size=4MiB app_type=wasm cloud_tunnel=true chain_algorithm=ecdsa_p256` |
| `esp32c5_generic_native` | `board=custom chip=esp32c5 flash_size=4MiB app_type=native cloud_tunnel=true chain_algorithm=ecdsa_p256` |
| `esp32c5_net_psram` | `board=esp32c5_devkit_c_1_n8r8 app_type=wasm wendy_net=true cloud_tunnel=true chain_algorithm=ml_dsa` |
| `esp32c6_generic` | `board=esp32c6_devkit_m_1 app_type=wasm cloud_tunnel=true chain_algorithm=ecdsa_p256` |
| `esp32c6_generic_native` | `board=esp32c6_devkit_m_1 app_type=native cloud_tunnel=true chain_algorithm=ecdsa_p256` |
| `esp32c6_net` (1) | `board=esp32c6_devkit_c_1_n8 app_type=wasm wendy_net=true cloud_tunnel=false chain_algorithm=ecdsa_p256` |
| `esp32c61_generic_native` | `board=esp32c61_devkit_c_1 cloud_tunnel=true chain_algorithm=ecdsa_p256` |
| `esp32s3_generic` | `board=custom chip=esp32s3 flash_size=4MiB app_type=wasm cloud_tunnel=true chain_algorithm=ecdsa_p256` |
| `esp32s3_generic_native` | `board=custom chip=esp32s3 flash_size=4MiB app_type=native cloud_tunnel=true chain_algorithm=ecdsa_p256` |
| `seeed_xiao_esp32s3_native` (2) | `board=seeed_xiao wendy_net=true sensor_link_av=true cloud_tunnel=true chain_algorithm=ml_dsa` |
| `m5_stamp_s3_native` | `board=m5_stamp_s3 app_type=native cloud_tunnel=true chain_algorithm=ecdsa_p256` |
| `esp32s31_generic_native` | `board=custom chip=esp32s31 flash_size=4MiB app_type=native cloud_tunnel=true chain_algorithm=ecdsa_p256` |
| `esp32s31_korvo_1_native` (2) | `board=esp32s31_korvo_1 wendy_net=true cloud_tunnel=true chain_algorithm=ml_dsa` |
| `dfr1172_firebeetle` | `board=dfr1172_firebeetle_2 app_type=wasm sensor_link_av=false cloud_tunnel=true chain_algorithm=ml_dsa` |
| `dfr1172_firebeetle_native` | `board=dfr1172_firebeetle_2 app_type=native sensor_link_av=false cloud_tunnel=true chain_algorithm=ml_dsa` |
| `dfr1172_firebeetle_camera` | `board=dfr1172_firebeetle_2 sensor_link_av=true csi_camera=ov5647 cloud_tunnel=true chain_algorithm=ml_dsa` |
| `waveshare_lcd_4b` | `board=waveshare_esp32p4_lcd_4b app_type=wasm cloud_tunnel=true chain_algorithm=ml_dsa` |
| `waveshare_lcd_4b_native` | `board=waveshare_esp32p4_lcd_4b app_type=native cloud_tunnel=true chain_algorithm=ml_dsa` |

### Build, flash, monitor

```bash
idf.py build
idf.py flash
idf.py monitor
```

On the ESP32-S31, add `--preview` after `idf.py`, as in the
[ESP32-S31 notes](#esp32-s31-notes).

## SensorLink

SensorLink lets a device stream video, audio or sensor data over WendyCom.
The device sends a list of its channels. A client, such as the Wendy CLI,
subscribes to the channels that it wants.

The SensorLink source on the device can come from one of two places:

- **A built-in source.** Wendy Lite contains sources for these boards: the
  Seeed Studio XIAO ESP32S3 Sense, the DFRobot FireBeetle 2 ESP32-P4 with a
  CSI camera, the ESP32-S31-Korvo-1 and ESP-Mosaico. To build the XIAO or the
  FireBeetle 2 with its source, use `sensor_link_av=true` (see
  [Values](#values)). The Korvo-1 always has its source. ESP-Mosaico gets its
  source from the [Mosaico dashboard sample](samples/mosaico_dashboard/README.md).
- **Your own source.** A native app can register its own source with
  `wendy_sensor_register_source()`. It then streams the data that you choose,
  from any hardware.

The Seeed Studio XIAO ESP32S3 Sense board streams its camera and its
microphone over SensorLink. Channel 0 streams MJPEG at the detected sensor's
maximum supported resolution, or at 640×480 if startup at maximum resolution
fails. When channel 0 offers a higher resolution, channel 2 offers 640×480 on
the same input. Both camera modes report the stock lens's estimated horizontal
field of view when known. Channel 1
streams signed 16-bit little-endian PCM audio at 16 kHz, mono, in chunks of
20 ms or more. The two are separate inputs and can stream at the same time,
to one client or to two.

To build the firmware with SensorLink, select the XIAO with
`sensor_link_av=true` (see [Pick a target and a board](#pick-a-target-and-a-board)):

```sh
tools/configure.py board=seeed_xiao wendy_net=true sensor_link_av=true \
  cloud_tunnel=true chain_algorithm=ml_dsa
idf.py build
```

After enrolling the device, use a Wendy CLI with SensorLink camera/audio support:

```sh
wendy device camera view --device wendy-lite:<device-hostname>.local
wendy device audio list --device wendy-lite:<device-hostname>.local
wendy device audio listen --device wendy-lite:<device-hostname>.local --id 1
```

USB also works with `--device wendy-lite:/dev/cu.usbmodem101`, using your board's
serial port. Streaming stops on unsubscribe or disconnect. Sensors that fail to
initialize are omitted from the manifest, and device management still starts.
The PDM microphone has no presence detection, so a XIAO ESP32S3 without the
Sense expansion board can still advertise its audio channel without producing
useful audio.

Camera initialization runs before networking to reserve contiguous DMA memory.
JPEG buffers use PSRAM with direct PSRAM DMA disabled. The XIAO configuration
also reserves 96 KiB of internal RAM for stacks and DMA and limits the Wi-Fi
buffers.

The ESP32-S31-Korvo-1 has its own SensorLink backend, see
[ESP32-S31-Korvo-1 V1.1](#esp32-s31-korvo-1-v11).

To write your own source, start from the
[sensorlink-demo-source](native_apps/sensorlink-demo-source/README.md) native
app. It streams video, audio and two sensor channels with no sensor hardware.
Copy it, and replace its test data with the data of your sensors.

## Target/Board specific notes

### ESP32-C61 notes

No published `espressif/wasm-micro-runtime` release lists `esp32c61` as a supported target yet, so WASM app support -- and every component that exists solely to bridge native code to WASM guests (`wendy_wasm`, `wendy_hal`, `wendy_hal_export`, and everything `wendy_hal_export` pulls in) -- is dropped from the build on this target via `EXCLUDE_COMPONENTS` set conditionally on `IDF_TARGET` in the root `CMakeLists.txt`, rather than depending on an unofficial WAMR fork. This is target-conditioned in `CMakeLists.txt` itself (not the board argfile) so it applies however `esp32c61` gets selected as the target. The C61 also has no RMT peripheral, so the NeoPixel HAL falls back to the SPI-backed `led_strip` driver automatically on chips where it's built.

### ESP32-S31 notes

The [Mosaico dashboard sample](samples/mosaico_dashboard/README.md) adds a native
touch UI with live motion and Wendy device status for ESP-Mosaico. It uses a
separately pinned ESP-IDF 6.2 development toolchain required by the board package.

Use ESP-IDF 6.1 for ESP32-S31. The SDK still lists `esp32s31` as a
[preview target](https://github.com/espressif/esp-idf/blob/v6.1/tools/idf_py_actions/constants.py),
so pass `--preview` to `idf.py`. Other Wendy Lite targets remain on ESP-IDF 6.0.3.

The `esp32s31_generic_native` profile uses 4 MB of flash, DIO flash access at
40 MHz, and the existing `partitions.ota.csv` layout. Its two app slots are
1,900,544 bytes each. PSRAM stays disabled, including on modules that contain it.
These are conservative profile settings, not specifications for a particular
development board. Check the board's flash configuration before flashing.

S31 supports native applications only. The pinned
[`espressif/wasm-micro-runtime` 2.4.0~1](https://components.espressif.com/components/espressif/wasm-micro-runtime/versions/2.4.0~1)
does not list this target, so Wendy excludes the WASM runtime and its adapters.
The `boards/wasm.defaults` overlay cannot enable WASM on S31.

To build with the same SDK as CI:

```sh
docker run --rm -v "$PWD:/project" -w /project espressif/idf:v6.1 \
  idf.py --preview -B build/esp32s31 -D SDKCONFIG=build/esp32s31/sdkconfig \
  @boards/esp32s31_generic_native.cfg -D IDF_TARGET=esp32s31 build
```

With a local ESP-IDF 6.1 environment, flash and monitor the same build:

```sh
idf.py --preview -B build/esp32s31 -D SDKCONFIG=build/esp32s31/sdkconfig flash monitor
```

Use the generated `build/esp32s31/flash_args` if flashing individual images with
esptool. S31's bootloader starts at `0x2000`; do not reuse another target's offsets.

#### ESP32-S31-Korvo-1 V1.1

The Korvo-1 profile has passed the hardware checks described at the end of
this section.

The `esp32s31_korvo_1_native` profile uses the
[Korvo-1 V1.1 board's 16 MB flash and 16 MB PSRAM](https://docs.espressif.com/projects/esp-dev-kits/en/latest/esp32s31/esp32-s31-korvo-1/user_guide.html).
It selects QIO flash at 80 MHz, octal PSRAM at 200 MHz, and `-O2` optimization.
Both HP cores run at the SDK's default 320 MHz. The 16 MB partition table gives
each OTA app slot 8,192,000 bytes. This layout differs from the generic profile,
so select the Korvo profile for the initial full flash before using its OTA images.
Use the generated `flash_args` when flashing individual images. ESP-IDF writes
a DIO boot header for the ROM and enables QIO in the second-stage bootloader,
so `flash_args` correctly reports `dio` even though the profile selects QIO.

Build and flash with a local ESP-IDF 6.1 environment:

```sh
idf.py --preview -B build/esp32s31-korvo-1 \
  -D SDKCONFIG=build/esp32s31-korvo-1/sdkconfig \
  @boards/esp32s31_korvo_1_native.cfg set-target esp32s31
idf.py --preview -B build/esp32s31-korvo-1 \
  -D SDKCONFIG=build/esp32s31-korvo-1/sdkconfig build
idf.py --preview -B build/esp32s31-korvo-1 \
  -D SDKCONFIG=build/esp32s31-korvo-1/sdkconfig flash monitor
```

The pre-production S31 revision 0.0 board requires ROM flashing with `--no-stub`;
esptool 5.6's stub failed at multiple baud rates. ESP-IDF 6.1's generated flash
configuration already selects ROM flashing for `idf.py flash`. When invoking
esptool directly, add `--no-stub` before `write-flash` and run from the build
directory so the paths in `@flash_args` resolve correctly. The `flash_args` file
contains image offsets and flash settings, but does not contain `--no-stub`.

The firmware uses PSRAM for large allocations and reserves 96 KiB of internal
RAM for DMA and task stacks. Wi-Fi uses the SDK's PSRAM defaults of 16 static RX
and 16 static TX buffers. TCP send and receive windows are 17,280 bytes, with
14 receive mailbox slots per socket. These are starting settings for concurrent
streaming and device management, not measured throughput claims. PSRAM XiP stays
disabled to avoid adding instruction traffic to the camera-buffer memory bus.

SensorLink channel 0 exposes 640×480 MJPEG from either supported DVP module.
OV3660 supplies JPEG directly; SC101IOT supplies YUV422 frames for the S31 JPEG
encoder. Channel 1 exposes both ES8389 microphone channels as stereo signed
16-bit little-endian PCM at 16 kHz. Camera and audio can stream together.
The source sensor rates are 25 fps for OV3660 and 15 fps for SC101IOT; actual
delivery rates depend on capture, encoding and the connection. The
[official board definitions](https://docs.espressif.com/projects/esp-board-manager/en/latest/references/boards/esp32_s31_korvo_1.html)
describe both camera variants. A missing sensor is omitted from the manifest.

Connect the Korvo's USB Type-C port marked UART to enroll or manage the board.
This port contains a USB-to-UART bridge connected to UART0, TX GPIO58 and RX
GPIO59. Wendy uses 115200 baud and the same console/management escape protocol
as its native USB transport. Select the bridge's serial device in the Wendy CLI.
The Type-C power port carries no data; the USB-A host port is not the programming
port. The ESP-IDF UART console provides boot and panic diagnostics. After
startup, Wendy's stdio hook owns ordinary input and output and suppresses
unframed logs while the serial port carries protocol traffic.

After enrollment through the bridge, use the device's Wi-Fi hostname for sensor
streaming. The 115200-baud serial connection is intended for setup and management:

```sh
wendy device camera view --device wendy-lite:<device-hostname>.local
wendy device audio listen --device wendy-lite:<device-hostname>.local --id 1
```

The optional SUB3 800×480 RGB display shows a native Wendy status page with
uptime, free PSRAM and Wi-Fi connection status. It uses one 768,000-byte PSRAM
framebuffer and refreshes status once per second. Touch input is not enabled.
To omit display startup, disable `CONFIG_WENDY_DISPLAY_ESP32S31_KORVO_1` in
this build's `menuconfig` and rebuild.

To omit onboard sensor startup, disable
`CONFIG_WENDY_SENSOR_LINK_ESP32S31_KORVO_1` in this build's `menuconfig` and rebuild.
`wendy_core_init()` starts the sensors and the display, so a native app with these
options on also gets the camera, the microphones and the status page. An app that drives these
peripherals itself leaves the options off (the default).
The generic S31 profile does not enable these peripherals. Speaker playback,
microSD, USB OTG and Ethernet are not initialized by the Korvo profile.
The generic S31 profile keeps the USB Serial/JTAG management transport; the
Korvo profile selects the UART bridge. Neither enables USB high-speed OTG.

Native apps can call ESP-IDF drivers and add ESP-DSP or ESP-NN components.
The firmware does not enable inference or DSP merely by selecting the board.
[S31 PIE/SIMD instructions run only on CPU1](https://github.com/espressif/esp-idf/blob/v6.1/docs/en/api-reference/system/freertos_idf.rst).
Place tasks that use those instructions on CPU1 and keep PIE calls out of ISRs
and critical sections. Wi-Fi keeps its SDK default CPU0 affinity; other tasks
retain their existing scheduling policy.

Before comparing performance, record the exact firmware revision, camera module,
transport and Wi-Fi signal strength. Measure camera alone, audio alone and both
together, then repeat during OTA or a TLS connection. Track delivered frames,
audio gaps, p95 latency, per-core load and the minimum free internal/DMA heap.
Compare the generic and Korvo profiles with the same non-sensor workload to
separate memory and compiler changes from the cost of sensor capture.

An opt-in benchmark build exercises internal RAM and PSRAM copies, then compares
an ESP-NN 1×1 convolution on CPU1 with its ANSI implementation. It validates the
outputs before reporting timings and emits `WENDY_BENCH` JSON records, including
heap snapshots every five seconds. Build it separately from the shipping profile:

```sh
idf.py --preview -B build/esp32s31-korvo-1-benchmark \
  -D SDKCONFIG=build/esp32s31-korvo-1-benchmark/sdkconfig \
  -D 'SDKCONFIG_DEFAULTS=sdkconfig.defaults;boards/esp32s31_korvo_1_native.defaults;boards/esp32s31_korvo_1_benchmark.defaults' \
  -D IDF_TARGET=esp32s31 build
idf.py --preview -B build/esp32s31-korvo-1-benchmark \
  -D SDKCONFIG=build/esp32s31-korvo-1-benchmark/sdkconfig flash monitor
```

The benchmark begins ten seconds after initialization. Use it to check memory
bandwidth and the optimized kernel on the actual board; it does not measure
end-to-end streaming performance. CI compiles this variant without publishing it
in the firmware catalog.

Save one boot's serial monitor output to a log file. Keep recording while camera
and audio stream to include the periodic heap samples, then summarize the saved
log:

```sh
python3 tools/korvo_benchmark.py /path/to/korvo.log
python3 tools/korvo_benchmark.py /path/to/korvo.log --json
```

Hardware validation on 2026-10-18 used a Korvo-1 V1.1 with rev0.0 silicon,
an OV3660 camera, ES8389 microphones and ESP-IDF 6.1. Boot confirmed 16 MB flash
in QIO mode at 80 MHz, 16 MB PSRAM at 200 MHz with the SDK memory test passing,
and a 320 MHz CPU clock. UART management reported native application support
and both sensors. A 30.6-second serial test of the normal firmware exercised simultaneous capture,
audio alone, camera restart, unsubscribe and management pings. All 19 completed
640×480 JPEGs and 67 stereo PCM blocks validated without ordering or timestamp
errors. Both microphone channels had nonzero samples without clipping. Two
unfinished camera frames were cancelled during unsubscribe. These counts reflect
the 115200-baud UART limit, not the sensors' full capture rates.

The SUB3 display was subsequently enabled and its Wendy status page and updating
uptime were visually confirmed on the board. A repeated 30.9-second UART test
with the display active validated 21 VGA JPEGs and 69 stereo PCM blocks, with
no ordering, timestamp or payload errors. Camera restart and management pings
also passed while the display continued refreshing.

The benchmark build measured the following with sensors initialized but idle,
before display support was enabled:

| Check | Measurement |
|---|---|
| Internal RAM copy, repeated 16 KiB block | 493.6 MiB/s |
| PSRAM copy, repeated 256 KiB block | 44.3 MiB/s |
| CPU1 INT8 1×1 convolution, ANSI | 3,873.4 µs per iteration |
| CPU1 INT8 1×1 convolution, optimized | 619.4 µs per iteration, 6.25× faster |
| Minimum free internal heap during the benchmark | 59,180 bytes |

Copy contents and convolution outputs matched their references. These are
single-run kernel measurements, not application throughput or latency guarantees.
The generic S31 profile remains build-tested only. Wi-Fi streaming, enrollment,
BLE connections, OTA rollback and the SC101IOT camera path still need hardware
validation. Playback and other uninitialized peripherals are outside this
profile's tested scope.

### ESP32-P4 notes

The P4 build assumes the on-board co-processor is an ESP32-C6 wired the same way as Espressif's ESP32-P4-Function-EV-Board (SDIO 4-bit on GPIO14-19 plus reset on GPIO54). This is the official Espressif reference layout that the currently supported boards copy verbatim.

All P4 profiles compile Wendy Net Wi-Fi and BLE carriers and use the
multi-carrier router profile with a 2 MiB mesh allocation ceiling in PSRAM.
Start with a fresh sdkconfig to pick up the mesh defaults, then
[enroll and enable the carriers](docs/wendy-net.md).

#### Other P4 boards

For a new board, copy one of the files in `boards/` (the `.defaults` overlay, its `.cfg` argfile, and a partition CSV) and adjust the flash size + partition table. If the C6 is on different pins or talks over SPI instead of SDIO, also override `CONFIG_ESP_HOSTED_P4_DEV_BOARD_FUNC_BOARD` and set the transport pins via `idf.py menuconfig` -> *Component config -> ESP-Hosted config*. If you have rev 3.0+ silicon, drop `CONFIG_ESP32P4_SELECTS_REV_LESS_V3` / `CONFIG_ESP32P4_REV_MIN_100` from `sdkconfig.defaults.esp32p4`.

## Writing WASM Apps

WASM apps can be written in Swift, Rust, C / C++ and AssemblyScript. See
[WASM apps](docs/wasm_apps.md) to write, build and deploy them, and for the
async callbacks and the API reference.

## Cloud enrollment

See [real PKI enrollment](docs/cloud-enrollment.md) for the PKI-enabled ESP32-C6 build,
USB setup with the Wendy CLI, and broker presence.
Cloud connections use the [TLS handoff and reconnect loop](docs/cloud-relay.md).

The release catalog also offers **esp32c5_net_psram** (8 MiB flash, 8 MiB quad
PSRAM) and **esp32c6_net** (8 MiB flash) with Wendy Net and WASM compiled in.
Wendy Net is enabled by default on these profiles. C5 supports a 5 MiB guest
and can relay traffic between several peers. C6 supports a 64 KiB guest and
connects to one peer at a time. See [Wendy Net configuration](docs/wendy-net.md)
for setup and board limits.

See [Bluetooth radio settings](docs/bluetooth-radio.md) to select a mesh BLE
profile or configure device-wide transmit power on ESP32-C5/C6.

## Verifying release signatures

Every file on the `nightly` pre-release and on each `vX.Y.Z` release (the
flash images, the radio companion image and `catalog.json`) is signed by
Wendy's code-signing service. Each file `<file>` gets two detached CMS
signatures over its SHA-384, attached to the same GitHub release:

- `<file>.mldsa.p7s`: ML-DSA-65 (post-quantum).
- `<file>.ecdsa.p7s`: ECDSA P-384.

The copies in the public image bucket have no signatures yet, and nothing
checks these signatures automatically yet; the commands below are a manual
check.

Each signature carries its signing certificate and the CA certificates above
it. The signing certificate's "CA Issuers" URL names its CA certificate, served
at `https://crl.pki.wendy.dev/<ca-id>/ca.der`:

    openssl pkcs7 -inform DER -in <file>.ecdsa.p7s -print_certs -text -noout | grep -E 'Subject:|CA Issuers'
    curl -fsSO https://crl.pki.wendy.dev/<ca-id>/ca.der
    openssl x509 -inform DER -in ca.der -out ecdsa-ca.pem

Take that URL only if it is on `crl.pki.wendy.dev`, and do the same for the
`.mldsa.p7s` file to get `mldsa-ca.pem`. The certificates in a signature are
supplied with it, so the chain is checked only against the CA certificate you
download.

ECDSA signature (OpenSSL 3 or later; use `-purpose any` if yours does not
know `codesign`):

    openssl cms -verify -binary -inform DER -in <file>.ecdsa.p7s -content <file> \
      -CAfile ecdsa-ca.pem -partial_chain -purpose codesign -no_check_time \
      -signer ecdsa-signer.pem -out /dev/null

ML-DSA signature: the ML-DSA key signs the file's SHA-384 digest, not the file,
so check it against the digest. This needs OpenSSL 4.0 or later. OpenSSL 3.5
and 3.6 cannot check ML-DSA CMS signatures without signed attributes, and
LibreSSL (the macOS default) has no ML-DSA.

    openssl dgst -sha384 -binary <file> > <file>.sha384
    openssl cms -verify -binary -inform DER -in <file>.mldsa.p7s -content <file>.sha384 \
      -CAfile mldsa-ca.pem -partial_chain -purpose codesign -no_check_time \
      -signer mldsa-signer.pem -out /dev/null

Each prints `CMS Verification successful`.

Then check who signed. Every Wendy repository's signatures chain to the same
CAs, so a valid chain alone does not show that this repository's build made
the signature. Print the signing certificate's URI name:

    openssl x509 -in mldsa-signer.pem -noout -ext subjectAltName
    openssl x509 -in ecdsa-signer.pem -noout -ext subjectAltName

Accept the file only if each shows exactly one name, the line
`URI:spiffe://wendy.sh/tenant/00000000-0000-0000-0000-000000000000/signer/<name>`
with this `<name>`, and reject anything else:

| Release | ML-DSA signature | ECDSA signature |
|---|---|---|
| `vX.Y.Z` | `wendy-lite-release` | `wendy-lite-release-ec` |
| `nightly` | `wendy-lite-nightly` | `wendy-lite-nightly-ec` |

Signing certificates are valid for 30 days. Each signature embeds a timestamp
of when it was made, but `openssl cms` does not check it. `-no_check_time`
turns off the validity-date check for every certificate in the chain, so an
expired signing certificate is still accepted. What still protects you is the
chain to the CA certificate you downloaded and the signer name check above.
These commands check neither expiry nor revocation.
