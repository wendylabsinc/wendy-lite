#!/usr/bin/env python3
"""Exercise the IDF stack predicate and its automatic native-app registration."""

import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


def run(*args, **kwargs):
    return subprocess.run(args, check=True, text=True, **kwargs)


def check_predicate(source, work, accepts_spm):
    # Compile the real SDK function, not a reimplementation of its condition.
    function = re.search(
        r"static inline bool esp_task_stack_is_sane_cache_disabled\(void\)\s*\{.*?\n\}",
        source.read_text(), re.S,
    )
    assert function, source
    harness = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
static uintptr_t stack;
static uintptr_t esp_cpu_get_sp(void) { return stack; }
static bool esp_ptr_in_dram(const void *p) {
    return (uintptr_t)p >= 0x4ff00000 && (uintptr_t)p < 0x4ffc0000;
}
#if CONFIG_ESP_SYSTEM_ALLOW_RTC_FAST_MEM_AS_HEAP
static bool esp_ptr_in_rtc_dram_fast(const void *p) {
    return (uintptr_t)p >= 0x50108000 && (uintptr_t)p < 0x50110000;
}
#endif
#if SOC_MEM_SPM_SUPPORTED && EXPECT_SPM
static bool esp_ptr_in_spm(const void *p) {
    return (uintptr_t)p >= 0x30100000 && (uintptr_t)p < 0x30102000;
}
#endif
FUNCTION
static void check(uintptr_t address, bool safe) {
    stack = address;
    assert(esp_task_stack_is_sane_cache_disabled() == safe);
}
int main(void) {
    check(0x4ff00000, true);
    check(0x4ffbffff, true);
    check(0x4ffc0000, false);
    check(0x50108000, CONFIG_ESP_SYSTEM_ALLOW_RTC_FAST_MEM_AS_HEAP);
    check(0x5010ffff, CONFIG_ESP_SYSTEM_ALLOW_RTC_FAST_MEM_AS_HEAP);
    check(0x50110000, false);
    check(0x300fffff, false);
    check(0x30100000, EXPECT_SPM && SOC_MEM_SPM_SUPPORTED);
    check(0x301010c0, EXPECT_SPM && SOC_MEM_SPM_SUPPORTED); /* observed crash */
    check(0x30101fff, EXPECT_SPM && SOC_MEM_SPM_SUPPORTED);
    check(0x30102000, false);
    check(0x48000000, false); /* external PSRAM remains unsafe */
    check(0x40000000, false); /* mapped flash */
    check(0, false);
}
""".replace("FUNCTION", function[0])
    c = work / "predicate.c"
    c.write_text(harness)
    for spm in (0, 1):
        for rtc in (0, 1):
            run(os.environ.get("CC", "cc"), "-std=c11", "-Wall", "-Wextra",
                f"-DSOC_MEM_SPM_SUPPORTED={spm}",
                f"-DCONFIG_ESP_SYSTEM_ALLOW_RTC_FAST_MEM_AS_HEAP={rtc}",
                f"-DEXPECT_SPM={int(accepts_spm)}", str(c), "-o", str(work / "predicate"))
            run(str(work / "predicate"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--idf", default=os.environ.get("IDF_PATH"), required=False)
    args = parser.parse_args()
    if not args.idf:
        parser.error("--idf or IDF_PATH is required")
    original = Path(args.idf) / "components/spi_flash/cache_utils.c"
    original_bytes = original.read_bytes()
    fixture = Path(__file__).parent / "spi_flash_registration"
    with tempfile.TemporaryDirectory(prefix="wendy-spm-test-") as temporary:
        work = Path(temporary)
        source = work / "idf-source"
        source.mkdir()
        shutil.copyfile(original, source / original.name)

        def configure(name, target=True, expect_patch=False, success=True):
            command = ["cmake", "-S", str(fixture), "-B", str(work / name),
                       f"-DWENDY_TEST_SPI_FLASH_SOURCE={source}",
                       f"-DCONFIG_IDF_TARGET_ESP32P4={'ON' if target else 'OFF'}",
                       f"-DWENDY_TEST_EXPECT_PATCH={'ON' if expect_patch else 'OFF'}"]
            result = subprocess.run(command, text=True, capture_output=True)
            assert (result.returncode == 0) == success, result.stdout + result.stderr
            return result

        configure("non-p4", target=False)
        configure("p4", expect_patch=True)
        configure("p4", expect_patch=True)  # configure again from unchanged IDF
        patched = work / "p4/wendy_patched/spi_flash/cache_utils.c"
        check_predicate(original, work, accepts_spm=False)
        check_predicate(patched, work, accepts_spm=True)
        shutil.copyfile(patched, source / original.name)
        configure("upstream-fixed")
        (source / original.name).write_text("/* unsupported IDF layout */\n")
        failed = configure("unsupported", success=False)
        assert "Cannot apply" in failed.stderr, failed.stderr
    assert original.read_bytes() == original_bytes, "Installed ESP-IDF changed"
    print("SPM predicate, native-app registration, flags, reconfiguration, fixed-IDF and rejection checks passed")


if __name__ == "__main__":
    main()
