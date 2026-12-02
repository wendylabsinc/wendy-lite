"""Boot order: the boot clock capture must precede every other initialization.

The firmware app_main() calls wendy_core_init() first and makes no start step
itself, so the firmware and the native apps start the same way. This test
compiles the actual main/wendy_main.c with mocks to check that. wendy_core.c
cannot compile on the host without large mocks, so the order of the start
steps inside wendy_core_init() is checked on its source text.
"""
from pathlib import Path
import os
import re
import subprocess
import tempfile

root = Path(__file__).resolve().parents[3]
source = Path(os.environ.get("WENDY_MAIN_SOURCE", root / "main/wendy_main.c"))
core_source = Path(os.environ.get("WENDY_CORE_SOURCE",
                                  root / "components/wendy_core/src/wendy_core.c"))

# 1. The firmware app_main(): wendy_core_init() first, then the benchmark.
declarations = r"""
#ifndef CLOCK_BOOT_MOCK_H
#define CLOCK_BOOT_MOCK_H
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
typedef int esp_err_t;
#define ESP_OK 0
#define ESP_FAIL -1
#define ESP_ERROR_CHECK(value) do { assert((value) == ESP_OK); } while (0)
esp_err_t wendy_core_init(void);
esp_err_t wendy_benchmark_start(void);
#endif
"""
harness = r"""
#include "mock.h"
void app_main(void);
static unsigned phase, core_calls, benchmark_calls;
/* wendy_core_init() makes the boot clock capture as its first step, then
 * SensorLink, PKI, BLE, Wi-Fi, Wendy Net and the display. */
esp_err_t wendy_core_init(void) {
    assert(phase++ == 0);
    ++core_calls;
    return ESP_OK;
}
esp_err_t wendy_benchmark_start(void) {
    assert(phase++ == 1);
    ++benchmark_calls;
    return ESP_OK;
}
/* The firmware main must not make the capture itself. */
void wendy_pki_clock_observe_boot(void) { assert(!"boot clock capture outside wendy_core_init()"); }
int main(void) {
    app_main();
    assert(core_calls == 1);
#if CONFIG_WENDY_KORVO_BENCHMARK
    assert(phase == 2 && benchmark_calls == 1);
#else
    assert(phase == 1 && !benchmark_calls);
#endif
    return 0;
}
"""
headers = ["wendy_core.h", "wendy_benchmark.h"]
with tempfile.TemporaryDirectory() as temporary:
    work = Path(temporary)
    (work / "mock.h").write_text(declarations)
    for header in headers:
        (work / header).write_text('#include "mock.h"\n')
    (work / "harness.c").write_text(harness)
    for pki in (1, 0):
        for benchmark in (1, 0):
            binary = work / f"boot-pki-{pki}-bench-{benchmark}"
            command = [os.environ.get("CC", "cc"), "-std=c11", "-Wall", "-Wextra", "-Werror",
                       "-fsanitize=address,undefined", "-I", str(work),
                       f"-DCONFIG_WENDY_PKI={pki}", f"-DCONFIG_WENDY_KORVO_BENCHMARK={benchmark}"]
            subprocess.run(command + [str(source), str(work / "harness.c"), "-o", str(binary)],
                           check=True)
            subprocess.run([str(binary)], check=True)
            print(f"actual app_main calls wendy_core_init first, PKI={pki} "
                  f"benchmark={benchmark}: PASS", flush=True)

# 2. The start steps inside wendy_core_init(), in order.
text = core_source.read_text()
start = text.index("\nesp_err_t wendy_core_init(void)\n{")
end = text.index("\n}\n", start)
body = text[start:end]
steps = [
    "wendy_core_wdt_feed();",
    "wendy_pki_clock_observe_boot();",
    "wendy_net_sensor_probe_init();",
    "wendy_sensor_link_init();",
    "wendy_pki_memory_init()",
    "wcom_start();",
    "wendy_wifi_init();",
    "wendy_net_peer_start();",
    "wendy_display_start();",
]
positions = []
for step in steps:
    assert body.count(step) == 1, f"wendy_core_init() must make {step} exactly once"
    positions.append(body.index(step))
assert positions == sorted(positions), \
    "wendy_core_init() start order changed: " + " -> ".join(
        step for _, step in sorted(zip(positions, steps)))
# Only comments and preprocessor lines between the WDT feed and the capture.
between = body[positions[0] + len(steps[0]):positions[1]]
code = [line for line in re.sub(r"/\*.*?\*/", "", between, flags=re.S).splitlines()
        if line.strip() and not line.strip().startswith("#")]
assert not code, f"code before the boot clock capture: {code}"
print("wendy_core_init start order: PASS", flush=True)
