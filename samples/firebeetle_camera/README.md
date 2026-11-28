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
