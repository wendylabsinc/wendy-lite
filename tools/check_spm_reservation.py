"""Verify the ESP32-P4 heap reservation in a linked ESP-IDF application.

TEMPORARY: the reservation is a workaround for an ESP-IDF 6.0.3 bug
(espressif/esp-idf#19020), built only with ESP-IDF older than 6.0.4.
Remove this script and its CI steps together with the reservation
(components/wendy_core/src/wendy_p4_spm_reservation.c).
"""

import argparse
import json
import re
import struct
from pathlib import Path

from elftools.elf.elffile import ELFFile

# The first ESP-IDF version that accepts task stacks in SPM. It must match the
# VERSION_LESS condition in components/wendy_core/CMakeLists.txt.
FIXED_IDF_VERSION = (6, 0, 4)

# Same pattern as _VERSION_CMAKE_RE in tools/configurator/esp_idf.py.
_VERSION_CMAKE_RE = re.compile(r"^\s*set\s*\(\s*IDF_VERSION_(MAJOR|MINOR|PATCH)\s+(\d+)\s*\)", re.MULTILINE)


def idf_version(idf_path: Path) -> tuple[int, int, int]:
    """Read the version of the ESP-IDF that made the build."""
    parts = dict(_VERSION_CMAKE_RE.findall((idf_path / "tools" / "cmake" / "version.cmake").read_text()))
    return (int(parts["MAJOR"]), int(parts["MINOR"]), int(parts["PATCH"]))


def verify(build_dir: Path) -> str:
    project = json.loads((build_dir / "project_description.json").read_text())
    elf_path = build_dir / project["app_elf"]
    needed = (project["target"] == "esp32p4"
              and idf_version(Path(project["idf_path"])) < FIXED_IDF_VERSION)
    with elf_path.open("rb") as stream:
        elf = ELFFile(stream)
        symbols = elf.get_section_by_name(".symtab")
        entries = symbols.get_symbol_by_name("wendy_p4_spm_reservation") or []
        if not needed:
            if entries:
                raise ValueError("Wendy SPM reservation present, but this target or ESP-IDF version does not need it")
            return "no Wendy SPM reservation (not needed)"

        if len(entries) != 1 or entries[0]["st_size"] != 8:
            raise ValueError("expected one 8-byte Wendy SPM reservation")

        entry = entries[0]
        address = entry["st_value"]
        table_start = symbols.get_symbol_by_name("soc_reserved_memory_region_start")[0]["st_value"]
        table_end = symbols.get_symbol_by_name("soc_reserved_memory_region_end")[0]["st_value"]
        if not (table_start <= address and address + 8 <= table_end):
            raise ValueError("Wendy SPM reservation lies outside the heap reservation table")
        if (address - table_start) % 8:
            raise ValueError("Wendy SPM reservation is misaligned in the heap reservation table")

        section = elf.get_section(entry["st_shndx"])
        start, end = struct.unpack_from("<II", section.data(), address - section["sh_addr"])
        spm_data_end = symbols.get_symbol_by_name("_spm_data_end")[0]["st_value"]
        aligned_data_end = (spm_data_end + 3) & ~3
        if not (0x30100000 < start == aligned_data_end <= end == 0x30102000):
            raise ValueError(f"unexpected Wendy SPM reservation [{start:#x}, {end:#x})")
        return f"reserved [{start:#x}, {end:#x}) outside the heap"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build_dir", type=Path)
    args = parser.parse_args()
    print(verify(args.build_dir))
