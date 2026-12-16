"""Verify the ESP32-P4 heap reservation in a linked ESP-IDF application."""

import argparse
import json
import struct
from pathlib import Path

from elftools.elf.elffile import ELFFile


def verify(build_dir: Path) -> str:
    project = json.loads((build_dir / "project_description.json").read_text())
    elf_path = build_dir / project["app_elf"]
    with elf_path.open("rb") as stream:
        elf = ELFFile(stream)
        symbols = elf.get_section_by_name(".symtab")
        entries = symbols.get_symbol_by_name("wendy_p4_spm_reservation") or []
        if project["target"] != "esp32p4":
            if entries:
                raise ValueError("Wendy SPM reservation present on a non-P4 target")
            return "no Wendy SPM reservation"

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
