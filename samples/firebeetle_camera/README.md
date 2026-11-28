# FireBeetle P4 RGB camera

A native Wendy Lite sample for a Raspberry Pi V1.3-compatible OV5647 on the
DFR1172 CSI connector. The SDK owns capture, hardware JPEG and SensorLink;
the sample just initializes the camera and Wendy core.

Use ESP-IDF 6.0.3. From this directory:

```sh
eim run 'idf.py reconfigure build' v6.0.3
wendy run --device wendy-lite:/dev/cu.YOUR_PORT --detach --yes
wendy device camera list --device wendy-lite:/dev/cu.YOUR_PORT
wendy device camera view --device wendy-lite:/dev/cu.YOUR_PORT --id 0
```

Use the USB port reported by Wendy discovery. `wendy run` installs this native
application image, replacing the previous application while retaining device
settings. No Wi-Fi credentials are required to view over USB.

Expected stream: MJPEG, 800x640. Frame rate depends on the connection.
The headless base profile is unchanged. This sample does not include thermal
capture or microphone audio. Camera detection failures leave management alive
and appear in `wendy device logs`.

The camera profile reserves 16 VFS registrations for Wendy transports, CSI,
and ISP. The camera stack uses esp_video 2.6.0 and esp_ipa 2.5.x for
early-revision P4 compatibility with ESP-IDF 6.

## IMX219 / Raspberry Pi Camera V2

Build this alternative in its own directory and configuration so the OV5647
settings remain separate:

```sh
idf.py -B build-imx219 -D SDKCONFIG=sdkconfig.imx219 -D FIREBEETLE_IMX219=ON build
```

Uses the same CSI wiring and SensorLink backend, with the IMX219 driver 0.4.0,
mode 2 (1632x1232 RAW10), and its ISP tuning table. This profile is based on
Joannis's FireBeetle sample. Hardware capture remains unverified; do not
replace the working OV5647 firmware until an IMX219 is attached for testing.

For Wendy CLI deployment of the IMX219 build, use a separate checkout of this
branch and configure its default build directory for IMX219 first:

```sh
idf.py -D FIREBEETLE_IMX219=ON -D SDKCONFIG=sdkconfig.imx219 reconfigure build
wendy run --device wendy-lite:/dev/cu.YOUR_PORT --detach --yes
```

Do not reuse a configured IMX219 build for an OV5647 camera. The explicit
profile is a build-time selection, not automatic camera switching.
