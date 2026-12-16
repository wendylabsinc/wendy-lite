# Bundled SensorLink sources

`CONFIG_WENDY_SENSOR_LINK_MOSAICO` exposes 1280x720 MJPEG at quality 75 on
channel 0 and mono microphone audio on channel 1. A dedicated capture task
drains the camera while a subscriber sends its previous JPEG. Two JPEG output
buffers hold at most one borrowed image and one waiting image. Capture replaces
the waiting image, so a slow subscriber resumes with the latest completed
capture. It never overwrites a borrowed image. Resolution and JPEG quality stay
unchanged.

The second JPEG buffer reserves another 1,843,200 bytes plus allocator alignment,
and the capture task has a 4 KiB stack. Capture and encoding run only while
subscribed. Stop waits for the bounded camera read or encode to finish and for
its raw buffer to return before stopping the driver. Restart discards any waiting
JPEG from the previous subscription.

For Mosaico, the sender's capture-duration counters measure waiting for a JPEG
from that task, not the background capture and encoding time. Dropped waiting
images are not transport submissions. Delivered FPS, end-to-end latency, and
memory headroom still need measurement on the board.

Open `wendy device logs --device <source>` to read retained SensorLink startup
failures, including the sensor or sender and its error name and numeric code.

Boards with a microphone expose camera channel 0/input 0 and microphone channel 1/input 1.
Each input has its own sender and retains at most one frame until its
transport completion callback, so the two stream concurrently and can have
different subscribing clients. A second subscriber for an occupied input
receives `BUSY`; a two-channel request reserves both channels only when both
are available.

`CONFIG_WENDY_SENSOR_LINK_XIAO_ESP32S3` targets the XIAO ESP32S3 Sense. Channel 0
offers the sensor's maximum MJPEG resolution as `camera`, with a VGA fallback
if initialization at maximum fails. When channel 0 offers a higher resolution,
channel 2 offers 640×480 MJPEG as `camera-vga` on the same input. Subscribe to
one mode at a time. Unsubscribe first to switch modes, and retry if the camera
is still busy finishing the previous stream. The subscription reports a failure
if the camera cannot start the requested mode.

With esp32-camera 2.2.0 the maximum resolutions are 1600×1200 for the OV2640,
2048×1536 for the OV3660 and 2560×1920 for the OV5640. Both camera modes
report a nominal horizontal field of view for the stock lens. Seeed specifies
85° horizontally for the OV3660. The OV2640 and fixed-focus OV5640 estimates
treat the published 68.7° and 68° angles as diagonal and convert them for a
4:3 image. See the [Seeed camera specifications](https://files.seeedstudio.com/wiki/XIAO/Seeed_Studio_XIAO_ESP32-S3_Series_Datasheet-26.11.3.pdf#page=23)
and the [OV3660 module drawing](https://files.seeedstudio.com/wiki/SeeedStudio-XIAO-ESP32S3/new-res/OV3660_Camera_Module_Specification.pdf).

The microphone supplies 16 kHz
mono PCM. An audio frame carries a 20 ms
block plus up to 140 ms that queued while the previous frame was sent, as much as the
PDM driver queues. Audio thus keeps pace while camera chunks slow the link and
loses samples only when one send stalls for longer than that.

`CONFIG_WENDY_SENSOR_LINK_ESP32S31_KORVO_1` targets the ESP32-S31-Korvo-1 V1.1.
Its audio goes through `esp_codec_dev`, which cannot report queued samples, so
each frame carries one 20 ms block.

`wendy_sensor_link_get_stats()` snapshots lifetime counters for each channel.
It reports the frames and bytes the transport took (counted when their buffer
comes back), refused frames, capture errors, and capture/completion duration
totals and maxima. A completion includes cancellation; it does not establish
successful delivery. Capture duration includes time spent
on failed reads and timeouts. Counters start at zero and are not reset when a
client disconnects.

The camera negotiates 640x480 JPEG from OV3660, or 640x480 UYVY from SC101IOT
and uses the S31 JPEG encoder at quality 80. It reserves two capture buffers
through `esp_video`, and one output buffer for hardware JPEG. Capture runs while
subscribed. A 100 ms dequeue timeout lets cancellation proceed when a sensor
stops delivering frames. Unsubscribe cancels the transport stream, waits for
any queued chunk to return its borrowed buffer, and then stops capture.

The ES8389 supplies 16 kHz interleaved stereo PCM in 20 ms blocks. The codec's
channel labels explicitly select the left and right microphones. The I2S path
uses TDM Philips format with clocks derived from XTAL, and the codec derives
its clock from BCLK. It does not enable the speaker amplifiers or DAC reference
loopback. The codec control device uses a 10 kHz I2C rate, matching Espressif's
S31 ES8389 test configuration; the camera uses 100 kHz on the shared bus.

Audio timestamps use read-completion time minus the 20 ms block duration.
When transmission falls behind, the I2S DMA queue can hold older samples, so
these timestamps do not provide precise capture timing or audio/video
synchronization. That requires capture timestamps and a buffer queue that
preserves them through transmission. This also makes the timestamp
uncertainty (`SensorData.ts_uncertainty_us`) hard to establish, so camera and
microphone frames report it as unknown.

A source that reads its sensor between two readings of the clock can report
one with `wendy_sensor_sample_time()` and `wendy_sensor_stream_push_timed()`,
as the chip temperature fixture in
`components/wendy_core/src/wendy_core_sensor_probe.c` does. This does not work
for audio, where the timestamp must be the one of the first sample in the
buffer, or for video, where it must be the start of the exposure (rolling or
global shutter).

Dependencies are pinned to `esp_video` 2.6.0 and `esp_codec_dev` 2.0.0-beta4.
The latter provides the ES8389 channel mapping and TDM APIs used here. The
component uses those drivers directly, without a display/BSP dependency.

Pin assignments and initialization follow Espressif's
[Korvo-1 V1.1 guide](https://docs.espressif.com/projects/esp-dev-kits/en/latest/esp32s31/esp32-s31-korvo-1/user_guide.html),
[board configuration](https://github.com/espressif/esp-board-manager/tree/main/esp_boards/esp32_s31_korvo_1),
and [pinned ES8389 tests](https://github.com/espressif/esp-audio-dev/blob/3d22df96b33942791bfcc297e449b7bfd0c9429e/esp_codec_dev/test_apps/codec_dev_test/main/boards/esp32s31/test_board_es8389.c).
The camera has a dedicated 20 MHz LEDC XCLK on GPIO55 before SCCB detection.
Camera SCCB and codec control share I2C0 on GPIO0/1, with reference-counted
startup ownership so failure of one device does not tear down the other.

Host tests cover sender concurrency, frame lifetime, manifest formats,
cancellation, and initialization rollback. They do not establish hardware
capture quality, achieved frame rate, microphone routing, or sustained Wi-Fi
throughput. Those require validation on the board.

## FireBeetle P4 OV5647

`CONFIG_WENDY_SENSOR_LINK_FIREBEETLE_P4` enables an OV5647 on the DFR1172's
15-pin MIPI-CSI connector. The configurator selects it with
`board=dfr1172_firebeetle_2 sensor_link_av=true csi_camera=ov5647` (opt-in). Sensor control uses GPIO7 (SDA)
and GPIO8 (SCL), shared with the header, with onboard pull-ups. The module
provides its own input clock; no extra clock wire is needed. Do not enable
this profile alongside another owner of I2C port 0. This profile is RGB-only;
combining thermal sensors requires explicit shared-bus/source composition.

The sensor supplies 800x640 RAW8; the P4 ISP converts to RGB565 and the
hardware encoder produces MJPEG at quality 70. The manifest advertises the
actual dimensions and leaves FPS unspecified (transport dependent). Capture
starts on subscription and stops on unsubscribe. A failed camera init leaves
Wendy device management available without advertising a phantom camera.

With the Wendy CLI, select the FireBeetle 2 board, enable the SensorLink
question and select the camera module. Without it, build from the repository
root with ESP-IDF 6.0.3:

```sh
tools/configure.py board=dfr1172_firebeetle_2 sensor_link_av=true csi_camera=ov5647 cloud_tunnel=true chain_algorithm=ml_dsa
idf.py build flash
wendy device camera list --device wendy-lite:/dev/cu.YOUR_PORT
wendy device camera view --device wendy-lite:/dev/cu.YOUR_PORT
```

The board overlay gives the same sdkconfig as the configure.py line above:
`idf.py @boards/dfr1172_firebeetle_camera.cfg set-target esp32p4`.

For an IMX219 (Raspberry Pi Camera V2) instead of the OV5647, select
`csi_camera=imx219`. It selects the 1632x1232 RAW10 mode, and
`project_include.cmake` gives esp_ipa the driver's ISP tuning file. Capture
on IMX219 hardware is not verified yet.

```sh
tools/configure.py board=dfr1172_firebeetle_2 sensor_link_av=true csi_camera=imx219 cloud_tunnel=true chain_algorithm=ml_dsa
idf.py build
```

Without the configurator, add the IMX219 overlay after the camera overlay:

```sh
idf.py "-DSDKCONFIG_DEFAULTS=sdkconfig.defaults;boards/dfr1172_firebeetle_native.defaults;boards/dfr1172_firebeetle_camera.defaults;boards/dfr1172_firebeetle_imx219.defaults" set-target esp32p4
idf.py build
```

`wendy_core_init()` starts the camera before networking, in the firmware and
in native apps built with the same configuration: they do not call
`wendy_sensor_link_init()`. The driver lives in the SDK component, not in
`app_main`. The headless profile remains opt-in to camera support. The shared
`esp_video` dependency is upgraded to 2.6.0; S31 camera hardware needs
regression validation with this version.
