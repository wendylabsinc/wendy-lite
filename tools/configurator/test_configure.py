#!/usr/bin/env python3
"""Compare the sdkconfig of each old configuration with its new configuration.

Read tools/configurator/conf_migration.yaml. Each entry has:

    old_conf     the old configuration: the name of boards/<old_conf>.cfg
    new_conf     the new configuration: configurator attribute values
    known_diffs  optional: the differences that are accepted, as
                 CONFIG_X: {old: "<old value>", new: "<new value>"}

The target is the chip that the new configuration gives (master_config.yaml).
For each entry, in the project folder:

1. Old conf: idf.py [--preview] "$(cat boards/<old_conf>.cfg);version.defaults" set-target <target>
2. New conf: tools/configure.py <new_conf as NAME=VALUE ...>
3. Compare the two generated sdkconfig files and report the differences.

An entry passes when its differences are exactly its known_diffs: a new
difference fails, and a known difference that is gone fails too.

--preview is added when the new configuration gives idf_preview: true, as
configure.py does.

Each run first checks catalog.json (project root): each binary built from
boards/<board_cfg>.cfg must have an entry with old_conf <board_cfg>, and the
catalog target, idf_version and preview must be the chip, idf_version and
idf_preview of the new configuration. A binary with a project_dir (a sample
app, not built from boards/*.cfg) is skipped.

--matrix FILE writes the entries and their ESP-IDF versions as a GitHub
Actions matrix, for .github/workflows/conf-migration.yml. That workflow runs
each entry with --board in an ESP-IDF container of the right version.

Each entry also needs the ESP-IDF version that its new configuration gives
(idf_version). An entry that needs another version than the active ESP-IDF
fails at once, without a set-target run. Thus a run of all the entries needs
one run for each ESP-IDF version.

Before each run, dependencies.lock is reset to its committed version (HEAD),
so both runs start from the same file. Uncommitted changes to it are lost.
build/ is deleted before each run: a failed run can leave a build/ that
idf.py refuses to clean, and all the next runs would then fail.

The test changes the project: sdkconfig, build/, dependencies.lock,
managed_components, sdkconfig.defaults.wendy and version.defaults. After the
test, the project has the new configuration of the last entry. The results are
in tools/configurator/test_results/<old_conf>/.

The comparison skips CONFIG_WENDY_VERSION, CONFIG_WENDY_BUILD_PROFILE and
CONFIG_WENDY_BOARD: configure.py sets them (from git, from the input values
and from the board value), and the old configuration has no source for them.

Activate ESP-IDF first. Each entry needs two set-target runs (about 1 min each).
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import time
from typing import Any

import conf_model
from conf_model import BOARD_OPTION, BUILD_PROFILE, ConfError, Model, read_yaml
from esp_idf import (
    CHIP,
    IDF_PREVIEW,
    IDF_VERSION,
    active_idf_version,
    idf_command,
    idf_version_matches,
    preview_option,
)
import solve
from wendy_version import WENDY_VERSION

_HERE = os.path.dirname(os.path.abspath(__file__))
ENTRY_LIST = os.path.join(_HERE, "conf_migration.yaml")
MASTER_CONF = os.path.join(solve.REPO_ROOT, "master_config.yaml")
CATALOG = os.path.join(solve.REPO_ROOT, "catalog.json")
# ESP-IDF version of a catalog binary without idf_version: the same default as
# the build matrix in .github/workflows/build.yml.
CATALOG_IDF_VERSION = "6.0.3"
RESULTS = os.path.join(_HERE, "test_results")
LOCK_FILE = "dependencies.lock"
VERSION_DEFAULTS = "# Release version overlay. Empty: no release version.\n"
NOT_SET = "<not set>"
ABSENT = "<absent>"
# configure.py sets these options (from git, from the input values and from the
# board value); the old configuration has no source for them.
NOT_COMPARED = frozenset({WENDY_VERSION, BUILD_PROFILE, BOARD_OPTION})
LOG_TAIL = 20
_NOT_SET_RE = re.compile(r"^# (CONFIG_\w+) is not set$")


@dataclass
class Entry:
    old_conf: str
    new_conf: dict[str, Any]
    cfg: str  # text of boards/<old_conf>.cfg
    target: str | None  # chip from the new configuration
    idf_version: str | None  # ESP-IDF version from the new configuration
    idf_preview: bool | None  # idf.py --preview, from the new configuration
    error: str | None  # why the new configuration cannot be solved
    known_diffs: dict[str, tuple[str, str]]  # CONFIG_X: (old value, new value)


def _shown(path: str) -> str:
    return solve.relative(path, os.getcwd())


def conf_arguments(conf: dict[str, Any]) -> list[str]:
    """Return NAME=VALUE arguments. A YAML boolean is written true or false."""
    return [f"{name}={str(value).lower() if isinstance(value, bool) else value}" for name, value in conf.items()]


def solve_target(
    model: Model, graph: dict[str, list[str]], new_conf: dict[str, Any]
) -> tuple[str, str, bool]:
    """Solve the new configuration without printing.

    Return its chip, ESP-IDF version and idf_preview.
    """
    inputs = {}
    for name, raw in new_conf.items():
        attr = model.attributes.get(name)
        if attr is None:
            raise ConfError(f'unknown attribute "{name}"')
        inputs[name] = attr.normalize(raw)
    solution = conf_model.evaluate(model, graph, inputs, {name: "new_conf" for name in inputs})
    if not solution.allowed:
        raise ConfError(conf_model.not_allowed_text(solution.forbidden))
    for name in (CHIP, IDF_VERSION, IDF_PREVIEW):
        if solution.values.get(name) is None:
            raise ConfError(f"{name} is undefined")
    return str(solution.values[CHIP]), str(solution.values[IDF_VERSION]), solution.values[IDF_PREVIEW] is True


def load_known_diffs(raw: Any, where: str) -> dict[str, tuple[str, str]]:
    """Check the known_diffs map of one entry. Return {CONFIG_X: (old value, new value)}."""
    if not isinstance(raw, dict) or not raw:
        raise ConfError(f"{where}: known_diffs must be a map with one or more CONFIG_ names")
    known = {}
    for name, values in raw.items():
        if not isinstance(name, str) or not name.startswith("CONFIG_"):
            raise ConfError(f"{where}: known_diffs: {name}: expected a CONFIG_ name")
        if name in NOT_COMPARED:
            raise ConfError(f"{where}: known_diffs: {name}: the test does not compare this option")
        if not isinstance(values, dict) or set(values) != {"old", "new"}:
            raise ConfError(f"{where}: known_diffs: {name}: expected a map with old and new")
        old, new = values["old"], values["new"]
        if not isinstance(old, str) or not isinstance(new, str):
            raise ConfError(f"{where}: known_diffs: {name}: old and new must be strings, put them in quotes")
        if old == new:
            raise ConfError(f"{where}: known_diffs: {name}: old and new are the same")
        known[name] = (old, new)
    return known


def load_entries(list_path: str, model: Model, graph: dict[str, list[str]]) -> list[Entry]:
    """Read the old conf -> new conf list and solve the target of each entry."""
    shown = _shown(list_path)
    data = read_yaml(list_path)
    if data is None:
        data = []
    if not isinstance(data, list):
        raise ConfError(f"{shown}: expected a list of entries, each with old_conf and new_conf")

    entries = []
    seen: set[str] = set()
    for i, item in enumerate(data):
        if (
            not isinstance(item, dict)
            or not {"old_conf", "new_conf"} <= set(item)
            or not set(item) <= {"old_conf", "new_conf", "known_diffs"}
        ):
            raise ConfError(f"{shown}: [{i}]: expected a map with old_conf, new_conf and optional known_diffs")
        old_conf, new_conf = item["old_conf"], item["new_conf"]
        if not isinstance(old_conf, str) or not old_conf:
            raise ConfError(f"{shown}: [{i}]: old_conf must be a name")
        if old_conf in seen:
            raise ConfError(f"{shown}: {old_conf}: given twice")
        seen.add(old_conf)
        if not isinstance(new_conf, dict) or not new_conf:
            raise ConfError(f"{shown}: {old_conf}: new_conf must be a map with one or more values")
        cfg_path = os.path.join(solve.REPO_ROOT, "boards", f"{old_conf}.cfg")
        if not os.path.isfile(cfg_path):
            raise ConfError(f"{shown}: {old_conf}: {_shown(cfg_path)} not found")
        with open(cfg_path, encoding="utf-8") as f:
            cfg = f.read().strip()
        known_diffs = {}
        if "known_diffs" in item:
            known_diffs = load_known_diffs(item["known_diffs"], f"{shown}: {old_conf}")

        target, idf_version, idf_preview, error = None, None, None, None
        try:
            target, idf_version, idf_preview = solve_target(model, graph, new_conf)
        except ConfError as e:
            error = f"new_conf: {e}"
        entries.append(Entry(old_conf, new_conf, cfg, target, idf_version, idf_preview, error, known_diffs))
    return entries


def check_catalog(entries: list[Entry], catalog_path: str = CATALOG) -> None:
    """Check that the entries cover each catalog binary built from boards/*.cfg.

    For each binary of catalog.json without a project_dir (or with "."), its
    board_cfg must be the old_conf of an entry, and its target, idf_version and
    preview must be the chip, idf_version and idf_preview of that entry. A
    binary with another project_dir (a sample app) is skipped. An entry with a
    solve error is not compared: its error is reported with the entry.

    Raise ConfError with all the problems.
    """
    shown = _shown(catalog_path)
    try:
        with open(catalog_path, encoding="utf-8") as f:
            catalog = json.load(f)
    except OSError as e:
        raise ConfError(f"{shown}: {e.strerror}") from None
    except json.JSONDecodeError as e:
        raise ConfError(f"{shown}: {e}") from None
    binaries = catalog.get("binaries") if isinstance(catalog, dict) else None
    if not isinstance(binaries, list):
        raise ConfError(f"{shown}: expected a binaries list")

    by_old_conf = {e.old_conf: e for e in entries}
    problems = []
    print(f"== Catalog binaries in {shown}")
    for i, binary in enumerate(binaries):
        if not isinstance(binary, dict):
            problems.append(f"binaries[{i}]: expected a map")
            continue
        name = binary.get("name", f"binaries[{i}]")
        project_dir = binary.get("project_dir", ".")
        if project_dir != ".":
            print(f"  {name}: skipped, built from {project_dir}, not from boards/*.cfg")
            continue
        board_cfg = binary.get("board_cfg")
        entry = by_old_conf.get(board_cfg) if isinstance(board_cfg, str) else None
        if entry is None:
            problems.append(f"{name}: board_cfg {board_cfg} has no entry in {_shown(ENTRY_LIST)}")
            continue
        print(f"  {name}: {board_cfg}")
        if entry.error:
            continue

        target = binary.get("target")
        if target != entry.target:
            problems.append(f"{name}: target is {target}, but the new_conf of {board_cfg} gives chip {entry.target}")
        raw_version = binary.get("idf_version", CATALOG_IDF_VERSION)
        version = str(raw_version).removeprefix("v")
        assert entry.idf_version is not None
        try:
            same_version = idf_version_matches(version, entry.idf_version)
        except ConfError:
            same_version = False
        if not same_version:
            given = f"is {raw_version}" if "idf_version" in binary else f"is not set (build.yml uses v{raw_version})"
            problems.append(
                f"{name}: idf_version {given}, but the new_conf of {board_cfg} gives idf_version {entry.idf_version}"
            )
        preview = binary.get("preview", False)
        if preview is not entry.idf_preview:
            given = f"is {json.dumps(preview)}" if "preview" in binary else "is not set (false)"
            problems.append(
                f"{name}: preview {given}, but the new_conf of {board_cfg} "
                f"gives idf_preview {json.dumps(entry.idf_preview)}"
            )
    if problems:
        count = f"{len(problems)} problem{'' if len(problems) == 1 else 's'}"
        raise ConfError(f"{shown}: {count}:\n" + "\n".join(f"  {p}" for p in problems))


def reset_lock_file() -> None:
    """Reset dependencies.lock to its committed version."""
    try:
        subprocess.run(
            ["git", "restore", "--source=HEAD", "--worktree", "--", LOCK_FILE],
            cwd=solve.REPO_ROOT,
            check=True,
            capture_output=True,
        )
    except subprocess.CalledProcessError as e:
        raise ConfError(f"cannot reset {LOCK_FILE}: {e.stderr.decode().strip()}") from None
    print(f"  reset {LOCK_FILE} to HEAD")


def _print_tail(path: str) -> None:
    with open(path, encoding="utf-8", errors="replace") as f:
        lines = f.readlines()[-LOG_TAIL:]
    for line in lines:
        print(f"    | {line.rstrip()}")


def run_step(label: str, command: list[str], shown: list[str], out: str, stem: str) -> bool:
    """Run one set-target command in the project; keep its sdkconfig as sdkconfig.<stem>."""
    src = solve.REPO_ROOT
    sdkconfig = os.path.join(src, "sdkconfig")
    if os.path.exists(sdkconfig):
        os.remove(sdkconfig)  # so a failed run cannot leave an old file
    # A failed run can leave a build/ without CMakeCache.txt. idf.py then
    # refuses to clean it, and set-target fails at once.
    shutil.rmtree(os.path.join(src, "build"), ignore_errors=True)
    reset_lock_file()
    log = os.path.join(out, f"{stem}.log")
    print(f"  {label}: {shlex.join(shown)}")
    sys.stdout.flush()

    start = time.monotonic()
    with open(log, "w", encoding="utf-8") as f:
        f.write(f"$ {shlex.join(command)}\n(in {src})\n\n")
        f.flush()
        rc = subprocess.call(command, cwd=src, stdout=f, stderr=subprocess.STDOUT)
    seconds = time.monotonic() - start

    if rc != 0 or not os.path.isfile(sdkconfig):
        print(f"  {label}: FAILED, exit code {rc}, after {seconds:.0f} s. Log: {_shown(log)}")
        _print_tail(log)
        return False
    shutil.copy2(sdkconfig, os.path.join(out, f"sdkconfig.{stem}"))
    print(f"  {label}: ok ({seconds:.0f} s)")
    return True


def parse_sdkconfig(path: str) -> dict[str, str]:
    """Return {CONFIG_X: value}. "# CONFIG_X is not set" gives <not set>."""
    values = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line.startswith("CONFIG_") and "=" in line:
                name, _, value = line.partition("=")
                values[name] = value
            elif m := _NOT_SET_RE.match(line):
                values[m.group(1)] = NOT_SET
    return values


def compare(old: dict[str, str], new: dict[str, str]) -> list[tuple[str, str, str]]:
    """Return (name, old value, new value) for each difference, sorted by name.

    The options in NOT_COMPARED are skipped.
    """
    diffs = []
    for name in sorted((old.keys() | new.keys()) - NOT_COMPARED):
        a, b = old.get(name, ABSENT), new.get(name, ABSENT)
        if a != b:
            diffs.append((name, a, b))
    return diffs


def format_diffs(diffs: list[tuple[str, str, str]]) -> list[str]:
    name_width = max(len(d[0]) for d in diffs)
    old_width = min(max(len(d[1]) for d in diffs), 40)
    return [f"{name:<{name_width}}  old: {a:<{old_width}}  new: {b}" for name, a, b in diffs]


def check_known(
    diffs: list[tuple[str, str, str]], known_diffs: dict[str, tuple[str, str]]
) -> tuple[list[tuple[str, str, str]], list[tuple[str, str, str]]]:
    """Return (unexpected, gone).

    unexpected: the differences that known_diffs does not give (other name or
    other values). gone: the known differences that are not in diffs.
    """
    found = set(diffs)
    unexpected = [d for d in diffs if known_diffs.get(d[0]) != (d[1], d[2])]
    gone = [(name, a, b) for name, (a, b) in sorted(known_diffs.items()) if (name, a, b) not in found]
    return unexpected, gone


def run_entry(entry: Entry, idf: list[str], active_version: str) -> tuple[bool, str]:
    """Run the old and the new configuration of one entry and compare.

    Return (passed, status). active_version is the version of the active ESP-IDF.
    """
    out = os.path.join(RESULTS, entry.old_conf)
    shutil.rmtree(out, ignore_errors=True)
    os.makedirs(out)
    if entry.error:
        print(f"  error: {entry.error}")
        return False, f"failed: {entry.error}"
    assert entry.target is not None and entry.idf_version is not None
    if not idf_version_matches(entry.idf_version, active_version):
        status = f"needs ESP-IDF {entry.idf_version}, active ESP-IDF is {active_version}"
        print(f"  error: {status}")
        return False, f"failed: {status}"

    with open(os.path.join(solve.REPO_ROOT, "version.defaults"), "w", encoding="utf-8") as f:
        f.write(VERSION_DEFAULTS)
    old_args = [*preview_option(entry.idf_preview is True), f"{entry.cfg};version.defaults", "set-target", entry.target]
    if not run_step("old conf", [*idf, *old_args], ["idf.py", *old_args], out, "old_conf"):
        return False, "failed: old conf"

    new_args = conf_arguments(entry.new_conf)
    configure_py = os.path.join(solve.REPO_ROOT, "tools", "configure.py")
    shown = ["tools/configure.py", *new_args]
    if not run_step("new conf", [sys.executable, configure_py, *new_args], shown, out, "new_conf"):
        return False, "failed: new conf"

    diffs = compare(
        parse_sdkconfig(os.path.join(out, "sdkconfig.old_conf")),
        parse_sdkconfig(os.path.join(out, "sdkconfig.new_conf")),
    )
    unexpected, gone = check_known(diffs, entry.known_diffs)
    diff_file = os.path.join(out, "diff.txt")
    if not diffs and not gone:
        print("  result: same sdkconfig")
        with open(diff_file, "w", encoding="utf-8") as f:
            f.write("same sdkconfig\n")
        return True, "same"

    report = []
    if diffs:
        marks = ["unexpected" if d in unexpected else "known" for d in diffs]
        report.append(f"{len(diffs)} differences (old conf vs new conf):")
        report += [f"  {mark:<10}  {line}" for mark, line in zip(marks, format_diffs(diffs))]
    if gone:
        report.append(f"{len(gone)} known differences not found (listed in {os.path.basename(ENTRY_LIST)}):")
        report += [f"  {'gone':<10}  {line}" for line in format_diffs(gone)]
    with open(diff_file, "w", encoding="utf-8") as f:
        f.write(f"{entry.old_conf}: ")
        f.write("".join(line + "\n" for line in report))
    passed = not unexpected and not gone
    if passed:
        status = f"same except {len(diffs)} known differences"
    else:
        status = f"{len(unexpected)} unexpected differences, {len(gone)} known differences gone"
    print(f"  result: {status} (details in {_shown(diff_file)})")
    for line in report:
        print(f"    {line}")
    return passed, status


def print_entries(entries: list[Entry]) -> None:
    print(f"== Entries in {_shown(ENTRY_LIST)}")
    for entry in entries:
        print(f"  {entry.old_conf}")
        print(f"      old conf: boards/{entry.old_conf}.cfg: {entry.cfg}")
        print(f"      new conf: {' '.join(conf_arguments(entry.new_conf))}")
        if entry.error:
            print(f"      error:    {entry.error}")
        else:
            print(f"      target:   {entry.target}")
            print(f"      ESP-IDF:  {entry.idf_version}{', preview' if entry.idf_preview else ''}")
        if entry.known_diffs:
            print(f"      known differences: {len(entry.known_diffs)}")
    if not entries:
        print("  (none)")


def write_matrix(entries: list[Entry], path: str) -> None:
    """Write the GitHub Actions matrix of the entries to path, as one JSON line.

    Each item has old_conf and idf_version (the ESP-IDF container version).
    Raise ConfError when an entry has an error.
    """
    failed = [e.old_conf for e in entries if e.error]
    if failed:
        raise ConfError(f"no matrix, these entries have errors: {', '.join(failed)}")
    include = [{"old_conf": e.old_conf, "idf_version": e.idf_version} for e in entries]
    with open(path, "w", encoding="utf-8") as f:
        f.write(json.dumps({"include": include}) + "\n")
    print(f"\nmatrix of {len(include)} entries written to {path}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="For each entry in tools/configurator/conf_migration.yaml, compare the sdkconfig "
        "of the old configuration (boards/<old_conf>.cfg) with the sdkconfig of the new "
        "configuration (configurator values). Runs in the project folder: it changes sdkconfig, "
        "build/, dependencies.lock (reset to HEAD before each run), managed_components, "
        "sdkconfig.defaults.wendy and version.defaults. Results go to "
        "tools/configurator/test_results/. Each run first checks that the entries cover the "
        "catalog.json binaries built from boards/*.cfg.",
    )
    parser.add_argument(
        "--board",
        action="append",
        metavar="OLD_CONF",
        help="test only this entry, by its old_conf name (give it more times for more entries)",
    )
    parser.add_argument(
        "--list", action="store_true", help="list the entries, their targets and ESP-IDF versions, and stop"
    )
    parser.add_argument(
        "--matrix",
        metavar="FILE",
        help="write the entries and their ESP-IDF versions to FILE as a GitHub Actions matrix (JSON), and stop",
    )
    args = parser.parse_args(argv)

    def body() -> int:
        model = conf_model.load(_shown(MASTER_CONF))
        graph = conf_model.build_graph(model)
        entries = load_entries(ENTRY_LIST, model, graph)
        check_catalog(entries)
        if args.board:
            known = {e.old_conf for e in entries}
            unknown = [name for name in args.board if name not in known]
            if unknown:
                raise ConfError(f"not in {os.path.basename(ENTRY_LIST)}: {', '.join(unknown)}")
            entries = [e for e in entries if e.old_conf in args.board]
        print()
        print_entries(entries)
        if args.matrix:
            write_matrix(entries, args.matrix)
            return 0
        if args.list or not entries:
            return 1 if any(e.error for e in entries) else 0

        idf = idf_command()
        active_version = active_idf_version()
        print(f"\nactive ESP-IDF: {active_version}")
        results: dict[str, tuple[bool, str]] = {}
        for entry in entries:
            print(f"\n== {entry.old_conf}")
            results[entry.old_conf] = run_entry(entry, idf, active_version)

        print(f"\n== Summary (results in {_shown(RESULTS)})")
        width = max(len(name) for name in results)
        for name, (passed, status) in results.items():
            print(f"  {'ok  ' if passed else 'FAIL'}  {name:<{width}}  {status}")
        return 0 if all(passed for passed, _ in results.values()) else 1

    return solve.run_cli(body)


if __name__ == "__main__":
    sys.exit(main())
