# SensorLink Demo Source

Wendy Lite native app written in C that acts as a SensorLink source. It
advertises four channels -- video, audio and two sensors -- and streams them to
any SensorLink client that subscribes. It needs no camera, microphone or sensor
hardware. The video is four JPEG test frames, embedded in the firmware image
and sent as MJPEG. The audio is an 800 Hz test tone, computed at boot. The
sensors send a synthetic temperature, and a composed sample that packs four
synthetic values.

Use it as a starting point for your own SensorLink source, or to test a
SensorLink client without the hardware.

## Supported boards

The app uses no board-specific I/O, so it runs on any board Wendy Lite
supports. The board comes from `sdkconfig.defaults.wendy`, which `wendy run`
writes for the device. It is not committed.

## Building

```sh
wendy run
```

## Viewing and listening

After enrolling the device, view the camera channel with the Wendy CLI:

```sh
wendy device camera view --device wendy-lite:<device-hostname>.local
```

Listen to the audio channel:

```sh
wendy device audio listen --device wendy-lite:<device-hostname>.local --id 1
```

`wendy device audio list` shows the audio channels. To save the raw PCM instead
of playing it, add `--stdout > tone.s16le`.

## Streaming

`app_main` registers a SensorLink source delegate with
`wendy_sensor_register_source()`. Its manifest advertises four
channels:

| Channel | Name          | Format                                                             |
|---------|---------------|--------------------------------------------------------------------|
| 0       | `camera`      | MJPEG video, 800x600                                               |
| 1       | `tone`        | PCM_S16LE audio, 16 kHz, mono                                      |
| 2       | `temperature` | sensor, schema `wendy.temperature.celsius.f32le.v1`, 1 Hz, 4 bytes |
| 3       | `composed`    | sensor, [composed schema](#composed-schema), 1 Hz, 10 bytes        |

Each channel is a separate input, so a client can stream any of them at once.
Wendy Sensor holds at most four streams (`WCOM_SENSOR_MAX_STREAMS`), counting
every client: one client can stream all four channels, but a fifth stream has
its begin refused until a slot frees. The camera is not paced: it sends as fast
as the link allows. On Wi-Fi that leaves the tone short, and it drops audio
(see [Test tone](#test-tone)). Subscribing to any other channel fails, and a
request that names one starts nothing.

Each channel has its own loop, in its own task: `video_loop` for channel 0,
`audio_loop` for channel 1, `simple_sensor_loop` for channel 2 and
`composed_sensor_loop` for channel 3. On subscribe, the loop opens the stream with
`wendy_sensor_stream_begin()`. If the stream is refused, it logs a warning
and waits for the next subscription. Otherwise it pushes buffers through
`wendy_sensor_stream_push()`, one in flight at a time. An unsubscribe or a
dropped client stops the loop. It then closes the stream with
`wendy_sensor_stream_end()` and waits for the close to complete, so a quick
resubscribe always starts a new stream.

`video_loop` pushes frames as fast as the link takes them, cycling through the
four embedded images.

`video_capture` stands in for a camera driver: it exposes the interface a real
one would, but serves the embedded frames instead of an image sensor, handing
out the next one on every capture. Nothing above it knows the difference --
`video_loop` streams whatever it is given, and would drive a real sensor
unchanged.

Frames are never copied. `video_capture_retrieve_jpeg_frame()` hands out a
pointer to where the frame already lives, and every successful call must be
paired with exactly one `video_capture_release_frame()`. Here that release does
nothing -- the frames are in flash and there is nothing to give back -- but
honouring the pairing is what keeps the same caller correct against a real
camera, whose frames must go back to the driver.

## Test tone

`audio_loop` streams an 800 Hz sine at about -6 dBFS. At 16 kHz, one period is
exactly 20 samples. So `audio_loop_init()` computes one 20 ms buffer of 320
samples at boot, which is exactly 16 periods. The buffer ends where it starts,
so sending it over and over gives a continuous tone, with no click between
buffers. Every push points at the same buffer, and nothing is copied.

A microphone delivers samples in real time. A computed tone has to pace itself,
or it would flood the link. The loop pushes one buffer every 20 ms, on a
schedule counted from the start of the stream, so a late wakeup never adds up
to drift. Each buffer's `ts_us` is the time of its first sample. If the link
stalls and the loop falls more than 100 ms behind, the loop drops the late
audio instead of sending a burst to catch up, as a microphone would lose
samples. It logs a warning at most once a second while this goes on.

To change the tone, edit `AUDIO_TONE_HZ` in
[main/audio_loop.c](main/audio_loop.c). The build fails if the buffer does not
hold a whole number of periods of the new frequency.

## Sensor channels

Both sensor channels send one sample per frame, as soon as it is taken: the
first right after subscribe, then one per period on a schedule counted from
the start of the stream. Each frame's `ts_us` is the time its sample was taken.
If the link stalls past the next sample, the loop skips the missed samples
instead of sending them in a burst, and logs a warning.

`simple_sensor_loop` (channel 2) sends a temperature once a second, in the
standard Wendy schema `wendy.temperature.celsius.f32le.v1`: one little-endian
float32 in degrees Celsius. The value is synthetic, a slow drift of ±1.5 °C
around 22 °C, one cycle a minute. It follows the boot clock, so the curve
carries on where it was across resubscribes.

`composed_sensor_loop` (channel 3) packs four values into each sample, in a
[composed schema](#composed-schema):

- `cpu_temp`, 45 ± 3 °C, one cycle every 90 s;
- `ambient_temp`, 22 ± 1.5 °C, one cycle a minute;
- `encoder`, a 12-bit count that turns 100 a sample and wraps around;
- `push_button`, which toggles on every sample.

All four are synthetic. Packed together, they are taken at the same time and
share one `ts_us`, and they hold one of the four stream slots instead of four.
A sample is 10 bytes, sent once a second.

## Composed schema

A composed schema packs several values into one sample. It lists the fields
between brackets, separated by commas, with no spaces. Channel 3 uses:

```text
[cpu_temp@0:wendy.temperature.celsius.f32le.v1,ambient_temp@32:wendy.temperature.celsius.f32le.v1,encoder@64.12:wendy.raw.i32le.v1,push_button@76.1:wendy.raw.bool.v1]
```

Each field is `name@address:schema`:

- `name` names the value. It is unique in the schema.
- `address` says where the value is, in bits: `index` or `index.length`.
  `index` is the field's first bit, and `length` is how many bits it takes.
  With no length, the field takes the full width of its schema: 32 bits for a
  float32.
- `schema` is the value's type: the schema a channel sending only that value
  would have. The field is decoded as a sample of that schema.

### Bit order

Bits are counted from the start of the sample, least significant bit first:
bit n is bit (n mod 8) of byte (n div 8), where bit 0 of a byte is its least
significant bit. A field's first bit is its least significant bit. So `@4.8`
takes bits 4 to 7 of byte 0 as the value's bits 0 to 3, then bits 0 to 3 of
byte 1 as its bits 4 to 7. Put another way: read the sample as one
little-endian integer, shift it right by `index`, and keep the low `length`
bits. A field that starts on a byte boundary and takes whole bytes is then in
plain little-endian byte order.

A field whose schema is big-endian counts the other way. Its bits are counted
from the most significant bit of each byte, so bit n is bit (7 - n mod 8) of
byte (n div 8), and its first bit is its most significant. A field that starts
on a byte boundary and takes whole bytes is then in plain big-endian byte
order. Channel 3 has no big-endian field.

### Short fields

A field shorter than the width of its schema holds the value's low bits. The
receiver sign-extends a signed integer and zero-extends an unsigned one, back
to full width. A bool is true when any of its bits is set. A float cannot be
cut, so it always takes its full width. `encoder@64.12`, an `i32` cut to 12
bits, holds -2048 to 2047.

### Placement

Fields must not overlap. They may come in any order and leave gaps. The
sender sets the bits no field uses to 0, and the receiver ignores them. The
sample runs to the last bit any field uses, rounded up to a whole byte, and
`sample_bytes` in the manifest gives its length.

Channel 3's fields end at bit 77, so its sample is 10 bytes:

| Bits  | Bytes                | Field          | Value                 |
|-------|----------------------|----------------|-----------------------|
| 0–31  | 0–3                  | `cpu_temp`     | float32, °C           |
| 32–63 | 4–7                  | `ambient_temp` | float32, °C           |
| 64–75 | 8, and bits 0–3 of 9 | `encoder`      | signed 12-bit integer |
| 76    | bit 4 of 9           | `push_button`  | bool                  |
| 77–79 | bits 5–7 of 9        | unused, 0      |                       |

`encoder` straddles a byte boundary: its bits 0 to 7 are byte 8, and its bits
8 to 11 are the low four bits of byte 9. The layout is defined once, by the
macros in [main/composed_sensor_loop.h](main/composed_sensor_loop.h). The
schema string and the packing are both built from them, so a change there
changes both.

## Embedded frames

`main/frames/frame_0.jpg` .. `frame_3.jpg` are 800x600 SMPTE colour bars,
generated by GStreamer and embedded via `EMBED_FILES` in
[main/CMakeLists.txt](main/CMakeLists.txt). They are committed on purpose, so
building this project never requires GStreamer.

To regenerate them (only needed when changing the pattern, geometry or quality):

```sh
./tools/gen-frames.sh
```

JPEG quality is hardcoded at 65, which puts each frame at ~29 kB -- smpte needs
a quality well below jpegenc's default of 85 to stay inside the 30 kB budget.
`PATTERN`, `QUALITY`, `WIDTH`, `HEIGHT`, `FRAME_COUNT` and `MAX_BYTES` are knobs
at the top of the script. It prints the size of every frame it wrote and exits
non-zero if any of them busts the budget.

Access the frames from C via [main/frames.h](main/frames.h):

```c
#include "frames.h"

for (size_t i = 0; i < frames_count(); i++) {
    struct frame_span f = frames_get(i);
    // f.data points into memory-mapped flash, f.size is the JPEG length.
    // Valid for the lifetime of the app -- do not free it.
}
```

`frames_get()` returns an empty span (`{NULL, 0}`) for an out-of-range index.
`app_main` logs each frame's size and SOI marker at boot as a smoke test.
