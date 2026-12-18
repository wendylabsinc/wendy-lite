# Configurator

Wendy Lite runs on different chips and boards, and a build can include different
features. The configurator defines how to select a configuration and how to
build the firmware from it.

## Goals

- **Build for different targets and boards.** The configurator builds Wendy Lite
  for a selected target and board, with a small set of options.
- **Work in all environments.** The configurator works in:
  - local development
  - CI
  - the Wendy CLI, for `wendy install` and `wendy run`
- **Keep the options few and well chosen.** The number of options must stay
  small. Users must be able to select the options themselves.
- **Save the configuration in the firmware.** The firmware stores the
  configuration that it was installed with. `wendy run` can then find how the
  target was installed.
- **Work with Kconfig.** Kconfig is the tool that we use for all firmware
  configuration. The configurator must work in combination with it.

## Basic principles

A configuration has four levels. Each level can depend on the levels before it.

### Level 0: board

The user selects a board from a list, or selects a custom board.

### Level 1: hardware

Level 1 describes the hardware.

- If the user selected a board from the list, the board defines all of level 1.
  The user has nothing to select.
- If the user selected a custom board, the user must select the hardware
  parameters. For example:
  - the target chip
  - the flash size
  - if the board has PSRAM, and its size

### Level 2: features

Level 2 contains the features that the user can enable or disable. For example:
WASM, Wendy Net, the Wendy Cloud tunnel and WendyCom over BLE.

A feature can depend on:

- other features. For example, the Wendy Cloud tunnel needs Wendy Cloud.
- the selections at level 0 and level 1. For example, WendyCom over BLE needs a
  board with a BLE radio.

### Level 3: Kconfig

Level 3 contains the Kconfig settings of the firmware. The selections at levels
0 to 2 must be able to change these settings, and a Kconfig setting must be able
to depend on these selections. For example:

- the flash size at level 1 sets `CONFIG_ESPTOOLPY_FLASHSIZE_8MB`
- WASM at level 2 sets `CONFIG_WENDY_WASM`

## Why not just use Kconfig?

Kconfig alone cannot do what the configurator must do. There are three reasons.

### Some settings cannot depend on other settings

In ESP-IDF, some hardware settings are a Kconfig `choice`. For example, the
flash size is the choice `ESPTOOLPY_FLASHSIZE`, with the members
`ESPTOOLPY_FLASHSIZE_1MB` to `ESPTOOLPY_FLASHSIZE_128MB`. The PSRAM mode and
speed (`SPIRAM_MODE_*`, `SPIRAM_SPEED_*`) are choices too.

`select`, `imply`, `set` and `set default` have no effect on a choice member.
Thus a board option or a feature option cannot set the flash size. The other
possible methods have problems:

- A `default <member> if <option>` works only in a copy of the choice that
  Kconfig reads before the ESP-IDF definition. Also, if an `sdkconfig` file
  exists, the default does not change when the option changes. The old value
  stays.
- A `sdkconfig.defaults` file can set a choice member, but it is a static file.
  Its values cannot depend on other options.

### The Wendy CLI must show the menu

`wendy install` and `wendy run` must let the user select the configuration. The
Wendy CLI is a console application in Go. ESP-IDF shows Kconfig with
`menuconfig`, which is a Python tool. We know of no Go library that reads
Kconfig files and shows them as a menu.

### Users must see only a few options

A Wendy Lite build has more than 1,000 Kconfig options. Most of them are for
experts, or are internal to ESP-IDF and its components. `menuconfig` shows all
the ESP-IDF menus, and a project cannot hide them.

The configurator is a front end on top of Kconfig. It shows the user a small
set of options and hides the complexity. It then changes each selection into
the related Kconfig settings.

## Solution

One YAML file describes the configuration:
[master_config.yaml](../master_config.yaml), in the repository root. The file has
two parts:

- the **attributes**: the values that make a configuration
- the **rules**: the links between the attributes, and between the attributes
  and the Kconfig settings

Two more sections are for the Wendy CLI: `display` (see [Display](#display))
and `simulator` (see [Simulator profiles](#simulator-profiles)).

The user gives the values of some attributes. The rules calculate the other
attributes. From all the attribute values, the configurator makes the
`sdkconfig` lines of the build.

The code of the configurator is in [tools/configurator/](../tools/configurator/).
To configure the build, run [tools/configure.py](../tools/configure.py) in the
repository root, for example `tools/configure.py board=seeed_xiao app_type=native`.
`tools/configurator/solve.py` takes the same arguments, but it only writes
`sdkconfig.defaults.wendy`.

### Format version

`format_version` at the top of `master_config.yaml` is the version of the file
format, `"MAJOR.MINOR"`. The current version is `"1.0"`.

```yaml
format_version: "1.0"
```

The Wendy CLI reads every `1.x` version. It refuses a version with another
major number, for example `"2.0"`, and asks the user to update the CLI or to
choose another Wendy Lite version with `--version`. Thus:

- Increase the minor number when the change stays readable by an older CLI
  that reads `1.x`.
- Increase the major number when an older CLI would reject the file or give
  another result, for example with a new rule kind, a new top-level key or a
  new condition operator.

### Attributes

An attribute is one value of the configuration. For example: the board, the
target chip, the flash size, or a feature such as Wendy Net. Each attribute has
a type (`string`, `size` or `boolean`) and can have a list of allowed values
(`enum`).

```yaml
attributes:
  board:
    type: string
    enum: [custom, seeed_xiao, esp32c6_devkit_c_1_n8, ...]
  chip:
    type: string
    enum: [esp32c6, esp32c61, esp32c5, esp32p4, esp32s3, esp32s31]
  idf_version:
    type: string
    enum: ["6.0.3", "6.1"]
  idf_preview:
    type: boolean
  flash_size:
    type: size
    enum: [4MiB, 8MiB, 16MiB, 32MiB]
  app_type:
    type: string
    enum: [native, wasm]
  wendy_net:
    type: boolean
  sensor_link_av:
    type: boolean
  csi_camera:
    type: string
    enum: [none, ov5647, imx219]
  cloud_tunnel:
    type: boolean
  chain_algorithm:
    type: string
    enum: [ecdsa_p256, ml_dsa]
```

### Rules

A rule has a condition on the attributes. When the condition is true, the rule
can:

- set the values of other attributes (`set`)
- add Kconfig lines to the `sdkconfig` (`sdkconfig`)
- mark the combination of values as not allowed (`valid: false`). The
  configurator then stops with an error.
- give a warning (`warn`, a map with an `id` and a `message`). The
  configurator shows the message and continues. The `id` is not used yet.
  The Wendy CLI shows the warning on the answer that gives it, see
  [Warnings](#warnings).

A rule can continue the rule before it with `else-if` or `else`, as in a
programming language.

For example, this rule sets the hardware of a board:

```yaml
  - if: board == "esp32c6_devkit_c_1_n8"
    set:
      chip: esp32c6
      flash_size: 8MiB
      psram_size: 0
```

This rule gives a warning when the ML-DSA certificate chain is selected on a
board without PSRAM:

```yaml
  - if: chain_algorithm == "ml_dsa" && psram_size == 0
    warn:
      id: w1
      message: This device does not have enough RAM to manage ML-DSA certificates correctly. We recommend a board with PSRAM to run ML-DSA.
```

A `valid: false` or `warn` rule cannot have `set` or `sdkconfig`. It is
evaluated with the final values, after all the other rules. `solve.py` lists
the warnings in its `Warnings` section and prints `warning: <message>` on
stderr. `configure.py` prints the warnings again after `idf.py set-target`.

### Inputs and dependencies

The rules make a dependency graph. An attribute depends on the attributes in
the condition of each rule that sets it. In the example above, `chip`,
`flash_size` and `psram_size` depend on `board`.

- An attribute that no rule sets is an **input**. It depends on no other
  attribute, and the user must give its value. For example, `board` and
  `app_type` are inputs.
- An attribute that a rule sets is **derived**. The configurator calculates its
  value.

For some values, no rule sets a derived attribute. For example, no rule sets
the chip and the flash size of a custom board. Then the user must give these
values too. If a value that the `sdkconfig` lines need stays undefined, the
configurator lists the missing values and stops. If a rule sets a value that is
different from the value of the user or of another rule, the configurator stops
with an error.

The levels of [Basic principles](#basic-principles) are not written in the
file. They come from the rules: the board rules set the hardware attributes,
and the attributes of all levels can add Kconfig lines. An attribute can depend
on any other attribute, but the graph must not have a cycle.

### From the attributes to the sdkconfig

The configurator applies the rules in the order of the graph. Thus, when the
configurator reads a condition, the attributes in it have their final values.
Then the configurator collects the `sdkconfig` lines of all the rules with a
true condition, in the order of the file, and writes them to
`sdkconfig.defaults.wendy`.

For example, these rules change the flash size into a member of the Kconfig
choice `ESPTOOLPY_FLASHSIZE`:

```yaml
  - if: flash_size == 4MiB
    sdkconfig: |
      CONFIG_ESPTOOLPY_FLASHSIZE_4MB=y
  - if: flash_size == 8MiB
    sdkconfig: |
      CONFIG_ESPTOOLPY_FLASHSIZE_8MB=y
```

The first line of `sdkconfig.defaults.wendy` is `CONFIG_WENDY_BUILD_PROFILE`.
It contains the input values (the values file and the `NAME=VALUE` arguments)
as a JSON object on one line, in the order of the attributes in
`master_config.yaml`. The values that the rules set are not in it. In
`sdkconfig.defaults.wendy`, Kconfig escapes the quotes:

```text
CONFIG_WENDY_BUILD_PROFILE="{\"board\":\"m5_stamp_s3\",\"app_type\":\"native\"}"
```

The firmware gets the string `{"board":"m5_stamp_s3","app_type":"native"}`.
JSON is YAML, so the text is a valid values file. The Wendy CLI writes the same
text. The device reports it, with `CONFIG_WENDY_VERSION` and the ESP-IDF
version, in the reply to the WendyCom command `get_build_info`.

The second line is `CONFIG_WENDY_BOARD`: the value of the `board` attribute
after the solve, for example `seeed_xiao` or `custom`. It is empty when the
board is undefined (for example `chip` and `flash_size` without `board`). The
Wendy CLI writes the same line. The device reports it in the `board` field of
the reply to the WendyCom command `get_device_info`.

```text
CONFIG_WENDY_BOARD="m5_stamp_s3"
```

`configure.py` adds `CONFIG_WENDY_VERSION` after `CONFIG_WENDY_BOARD`.
It is the version of the wendy-lite source, from git (see
[Wendy version](#wendy-version)). `solve.py` does not write it.

`configure.py` then runs `idf.py set-target <chip>` with
`sdkconfig.defaults.wendy` as the only `SDKCONFIG_DEFAULTS` file. It is a
defaults file, but the configurator makes it from the attributes. This solves
the problem of
[the settings that cannot depend on other settings](#some-settings-cannot-depend-on-other-settings).

`sdkconfig.defaults.wendy` contains all the settings of the build. The first
`sdkconfig` rules of `master_config.yaml` give the base settings (a rule with
no condition) and the settings of each chip (`if: chip == ...`). The other
rules come after them, so their lines win. ESP-IDF also reads
`sdkconfig.defaults.wendy.<chip>`, but this file does not exist.

The base and chip rules are copies of `sdkconfig.defaults` and
`sdkconfig.defaults.<chip>`. `configure.py` does not read these files, but the
old board builds (`idf.py @boards/<board>.cfg set-target <chip>`, the CI board
builds) still do. Until the old builds are removed, make a change to these
settings in both places.

### Wendy version

`CONFIG_WENDY_VERSION` (Kconfig menu "Wendy Core") is the version of the
wendy-lite source. It does not come from `master_config.yaml`: `configure.py`
gets it from git in the repository root
([tools/configurator/wendy_version.py](../tools/configurator/wendy_version.py)).

| Source                                      | `CONFIG_WENDY_VERSION`                                         |
| ------------------------------------------- | -------------------------------------------------------------- |
| HEAD has the tag `v0.15.0`                  | `0.15.0`                                                       |
| HEAD has another tag (`v1.0.0-rc1`) or none | `1d93ece2f307d9722325a6f2eebe52fdcd475740` (full commit hash) |
| tracked files with uncommitted changes      | `0.15.0-dirty` or `1d93ece2f307d9722325a6f2eebe52fdcd475740-dirty` |
| no git, or not a git checkout               | empty, with a warning                                          |

Only tags `vX.Y.Z` give a version, as in the release CI
(`.github/workflows/build.yml`). If HEAD has more than one, the highest version
is used. Untracked files do not add `-dirty`, as with `git describe --dirty`.
`idf.py set-target` can change `dependencies.lock`, which is tracked. Then the
next `configure.py` run gives `-dirty`.

The device reports `CONFIG_WENDY_VERSION` as `os_version` in the replies to the
WendyCom commands `get_device_info` and `get_build_info`. Both give the same
value, also when it is empty.

`solve.py`, the Wendy CLI and the CI board builds do not write
`CONFIG_WENDY_VERSION`. In these builds it is empty.

### ESP-IDF version

The attribute `idf_version` gives the ESP-IDF version that the build needs. It
is 6.0.3, except for the ESP32-S31, which needs ESP-IDF 6.1. ESP-IDF 6.1
supports the ESP32-S31 only as a preview target, so the attribute
`idf_preview` is true for it:

```yaml
  - if: chip == "esp32s31"
    set:
      idf_version: "6.1"
      idf_preview: true
  - else:
    set:
      idf_version: "6.0.3"
      idf_preview: false
```

When `idf_preview` is true, `configure.py` adds `--preview` to `idf.py`.

Before `idf.py set-target`, `configure.py` reads the version of the active
ESP-IDF from `$IDF_PATH/tools/cmake/version.cmake`. If it is not the version of
`idf_version`, `configure.py` stops with an error and does not run `idf.py`.
The versions must be equal. A missing number is 0, as in the ESP-IDF tags:
`6.1` is 6.1.0. For now, `configure.py` does not select ESP-IDF. The user must
activate the correct version first.

## Questions in the Wendy CLI

`wendy install` and `wendy run` ask the user for the input values. The Go
configurator of the Wendy CLI (`go/internal/cli/litebuild` in WendyOS) reads
the same `master_config.yaml`. For the same input values, it gives the same
`sdkconfig` lines as `solve.py`.

### Display

The section `display` of `master_config.yaml` tells the Wendy CLI how to ask the
questions. The Python configurator does not read it. Each entry is the name of
an attribute, with these keys. All the keys are optional.

- `title`: the question title. The default is the attribute name.
- `help`: a line under the question.
- `priority`: the order of the questions, smaller first. See
  [Order of the questions](#order-of-the-questions).
- `default`: the preselected answer. The CLI uses it only when it is allowed,
  and when the user has no allowed answer from the last run. See
  [Previous answers](#previous-answers).
- `values`: the label of each enum value, or of `true` and `false`.

```yaml
display:
  board:
    title: Board
    priority: 1
    values:
      seeed_xiao: Seeed Studio XIAO ESP32S3
```

The type of the attribute gives the type of the question: a list for an enum,
yes or no for a boolean, and a text for an attribute without enum.

An attribute that is not in `display` is internal, for example `psram_size`
or `idf_version`. The CLI never shows an internal attribute. An entry with no
keys (`psram_size:` alone) makes the attribute visible. When an internal
attribute has only one allowed value, the CLI takes it and does not show it.
When the CLI must ask for an internal attribute, it stops with an error: the
attribute must be added to `display`.

### Order of the questions

The question order is an order of the graph: an attribute comes after the
attributes that it depends on. The attributes are sorted by `priority`, then
in the order of `attributes`. An attribute without priority comes after the
others. Each attribute takes the attributes that it depends on with it, before
it.

The CLI goes through the attributes in this order. At each attribute, it
applies the rules that set the attribute, as in
[From the attributes to the sdkconfig](#from-the-attributes-to-the-sdkconfig).
Then:

- If a rule set the attribute, the CLI shows the value of a visible attribute.
  There is no question.
- If the `sdkconfig` lines, the chip, `idf_version` and `idf_preview` do not
  need the attribute, directly or through the rules, the CLI skips it. The
  attribute stays undefined. These are the values that `configure.py` needs.
- Else the CLI finds the allowed answers. If only one answer is allowed, the
  CLI takes it, shows it for a visible attribute and asks no question. If more
  answers are allowed, the CLI asks the question and shows only the allowed
  answers. For an internal attribute, this is an error.

### Allowed answers

An answer is allowed when the next questions have answers that give an allowed
configuration: no conflict, no `valid: false` rule with a true condition, and
no missing value. These are the checks of `solve.py`. The CLI finds the
allowed answers with a search over the values of the next questions. For an
attribute without enum, the search uses one value of each set of values that
the conditions cannot tell apart.

The CLI applies a rule only when all the attributes in its condition have
their final values. Thus a condition such as `!wendy_net` is not true before
the user answers the `wendy_net` question.

The answers and the only allowed values are the input values. They go to
`CONFIG_WENDY_BUILD_PROFILE`. `solve.py` with the same values as `NAME=VALUE`
arguments gives the same `sdkconfig.defaults.wendy`.

### Warnings

The CLI shows a `warn` rule on the answer that makes its condition true, before
the user chooses it. The same search as for the allowed answers tells, for each
answer, which warnings are true in every allowed configuration with that
answer. Such a warning goes with the answer, unless it is true with every
answer: then an earlier answer or a given value decided it.

For example, `w1` reads `chain_algorithm` and `psram_size`. `psram_size` has no
priority, so it comes after `chain_algorithm`, and a board rule sets it. With a
board without PSRAM, the `ml_dsa` answer of `chain_algorithm` gives `w1`, and the
`ecdsa_p256` answer does not.

- In a list, the answer has a `⚠` after its label. The warning is under the
  list while the answer is highlighted.
- In a yes or no question, the warning is above the question:
  `⚠ If you answer Yes: <message>`.
- After the answer, the CLI shows the warning again.

At the end of the questions, the CLI shows the warnings that no answer gave,
for example the warnings of `--build-attr` values. The CLI shows each warning
once. A warning does not stop the build.

### Previous answers

The CLI keeps the input values of the last run in its cache
(`wendy-lite-build/answers.json`). The next run preselects the previous answer
of each question when it is allowed, else `display.default`. An input value of
an older run stays in the file until a run answers the same question again.
When `master_config.yaml` changes, the CLI ignores the attributes and the values
that are no longer valid.

### Simulator profiles

`wendy vm create --profile <profile>` builds the firmware of a Wendy Lite
simulator. The section `simulator` of `master_config.yaml` gives the input
values of each profile: `wendy-lite` (WASM app) and `wendy-lite-native`
(native app).

```yaml
simulator:
  wendy-lite-native:
    board: custom
    chip: esp32c6
    flash_size: 8MiB
    app_type: native
    sensor_link_av: false
    wendy_net: false
    cloud_tunnel: false
    chain_algorithm: ecdsa_p256
```

A profile is a map `name: value`, as in a values file, and no value can be
empty. The CLI asks no question for a simulator. Thus a profile gives a value
to each visible attribute, and the rules give the internal attributes. A
profile must give an allowed configuration with no missing value, and no
warning.

The simulator runs in esp-emu, which emulates an ESP32-C6 without PSRAM. Thus
each profile has these values:

- `board: custom` and `chip: esp32c6`. A board of `master_config.yaml` can add
  pins or peripherals that esp-emu does not have.
- `flash_size: 8MiB`. This gives the WASM runtime its partition table and
  native apps their OTA slots. The CLI accepts a firmware image of 16 MiB or
  less.
- `chain_algorithm: ecdsa_p256`. ML-DSA gives warning `w1` without PSRAM.
- `sensor_link_av: false` and `cloud_tunnel: false`. A simulator has no camera
  or microphone, and it is never enrolled.

`conf_model.py` checks the profile names (lowercase letters, digits and `-`),
the attribute names and the values. `check_variants.py` solves each profile
(see [Build variants in CI](#build-variants-in-ci)).

The Wendy CLI (`go/internal/cli/litebuild` in WendyOS) reads this section. It
stops with an error when the profile is missing or leaves a question.

## Check all the combinations

[tools/configurator/all_combinations.py](../tools/configurator/all_combinations.py)
tries all the combinations of input values of `master_config.yaml`. Run it
after each change to the attributes or the rules:

```sh
tools/configurator/all_combinations.py
```

The script goes through the attributes as the Wendy CLI does (see
[Order of the questions](#order-of-the-questions)). Each needed attribute that
no rule sets gets each of its values in turn: the enum, or `true` and `false`
for a boolean. Thus the combinations are the ones that a user can enter. For an
attribute without enum, the script uses one value of each set of values that the
conditions cannot tell apart.

Each combination gets the checks of `solve.py`. There are three results:

- **OK**: the configuration is allowed. It can have warnings (`warn` rules):
  the summary gives the number of OK combinations with a warning.
- **Not allowed**: a `valid: false` rule matches. The combination is skipped.
- **Error**: a conflict or a missing value. This is a problem in
  `master_config.yaml`, and it must be corrected.

It is also an error when the Wendy CLI must ask an internal attribute: 2 or more
of its values give an allowed configuration. When there is an error, the exit
code is 1.

Each combination is written as `NAME=VALUE` arguments, which `solve.py` and
`configure.py` accept.

### Variants

The OK combinations that give the same firmware make one **variant**. The same
firmware is the same chip, `idf_version`, `idf_preview` and the same `sdkconfig`
lines, in the same order. `CONFIG_WENDY_BUILD_PROFILE`, `CONFIG_WENDY_BOARD`
and `CONFIG_WENDY_VERSION` are not part of the comparison. The same `sdkconfig`
lines, chip and ESP-IDF version give the same `sdkconfig` after
`idf.py set-target`.

The **main combination** of a variant is the one with the fewest input values.
On a tie, it is the first one. The other combinations are its **aliases**. For
example, `board=esp32c6_devkit_m_1` gives the same firmware as
`board=custom chip=esp32c6 flash_size=4MiB`.

The script prints the variants with aliases. `--all` prints all the variants.

## Build variants in CI

CI does not compile all the variants. The variants that CI compiles are in
[tests/build-variants/variants.yaml](../tests/build-variants/variants.yaml).
This file is written by hand. It has six sections:

1. One variant for each chip: the most capable one, without the SensorLink
   camera and microphone (`sensor_link_av` off). A native app, each other
   feature on, then the largest flash and PSRAM. Exception: the Korvo-1
   always has the SensorLink camera and microphone.
2. The ESP32-C5 variant of section 1, with the ECDSA P-256 certificate chain.
3. The XIAO variant of section 1, with the SensorLink camera and microphone
   (`sensor_link_av` on).
4. The ESP32-C6 variant of section 1, with the Wendy Cloud tunnel off.
5. The ESP32-C6 variant of section 1, with Wendy Net off.
6. The ESP32-C6 variant of section 1, with a WASM app.

Certificate chain: each variant with PSRAM has `chain_algorithm=ml_dsa`, each
variant without PSRAM has `chain_algorithm=ecdsa_p256`. The ESP32-C5 has both
(sections 1 and 2).

Each variant has these keys:

```yaml
  - combination: board=esp32c6_devkit_c_1_n8 app_type=native wendy_net=false cloud_tunnel=true chain_algorithm=ecdsa_p256
    chip: esp32c6
    idf_version: "6.0.3"
    idf_preview: false
    tested: true
    aliases:
      - board=custom chip=esp32c6 flash_size=8MiB app_type=native cloud_tunnel=true chain_algorithm=ecdsa_p256
```

- `combination`: the combination that CI compiles.
- `chip`, `idf_version`, `idf_preview`: the values that the combination gives.
  CI uses them for the `espressif/idf` container and for `--preview`.
- `tested`: `false` and CI does not compile the variant.
- `native_apps` (optional, default `false`): `true` and CI also compiles the
  native apps of [native_apps/](../native_apps) with this firmware
  configuration (see [Native apps in CI](#native-apps-in-ci)). The combination
  must give `app_type` native.
- `aliases`: other combinations that must give the same firmware. CI does not
  compile them. Use `all_combinations.py --all` to find the aliases of a
  combination.

The workflow
[.github/workflows/build-variants.yml](../.github/workflows/build-variants.yml)
runs on each pull request, on each push to `main`, and manually:

1. The first job does two checks with Python only, without ESP-IDF and without
   a compile:
   - `tools/configurator/all_combinations.py`: each combination of
     `master_config.yaml` gives `sdkconfig` lines (no error).
   - [tests/build-variants/check_variants.py](../tests/build-variants/check_variants.py):
     in `variants.yaml`, each combination and each alias is allowed and gives
     no error, each alias gives the same firmware as its combination,
     `chip`, `idf_version` and `idf_preview` are the values of the
     combination, and a variant with `native_apps: true` gives `app_type`
     native. The script also solves each simulator profile of
     `master_config.yaml` (see [Simulator profiles](#simulator-profiles)): it
     must be allowed and give no warning.
2. Then there is one build job for each variant with `tested: true`. The jobs
   run in parallel. A job compiles the combination in the `espressif/idf`
   container of its `idf_version`: `tools/configure.py <combination>`, then
   `idf.py build` (with `--preview` when `idf_preview` is true).

## Native apps without the Wendy CLI

A native app replaces the firmware on the device. Thus it is built with the
configuration of the firmware: the same `sdkconfig` lines, the same
`CONFIG_WENDY_BUILD_PROFILE`, `CONFIG_WENDY_BOARD` and `CONFIG_WENDY_VERSION`.
After the app starts, the device reports them again in the replies to
`get_build_info` and `get_device_info`.

`wendy run` does these steps for a native app (WendyOS
`go/internal/cli/providers/microwendy.go`):

1. It gets the Wendy Lite version and the build profile from the device
   (`get_build_info`).
2. It writes `sdkconfig.defaults.wendy` in the app project: the solution of
   the build profile with the `master_config.yaml` of that version, with
   `CONFIG_WENDY_BUILD_PROFILE`, `CONFIG_WENDY_BOARD` and
   `CONFIG_WENDY_VERSION`, but without the
   `CONFIG_PARTITION_TABLE_*` lines. These lines name a partition CSV file of
   the wendy-lite repository, which the app project does not have.
3. It makes sure that the project `CMakeLists.txt` has this line before
   `include($ENV{IDF_PATH}/tools/cmake/project.cmake)`, and that the project
   has a `sdkconfig.defaults` file (the app's own defaults, which win):

   ```cmake
   set(SDKCONFIG_DEFAULTS "sdkconfig.defaults.wendy;sdkconfig.defaults")
   ```

4. It sets the `version` of the `wendy_core` git dependency in
   `main/idf_component.yml` to the Wendy Lite version of the device.
5. It selects the ESP-IDF of `idf_version`, then runs
   `idf.py [--preview] set-target <chip>` and `idf.py gen_project_binary`.

To do the same without the CLI and without a device, run
`tools/configure.py --app` in the app project folder. It does steps 2 and 5
for the combination that you give:

```sh
cd native_apps/blink-led
../../tools/configure.py --app board=esp32c6_devkit_c_1_n8 app_type=native
idf.py gen_project_binary
```

With `--app`, `configure.py`:

- first checks the line in `CMakeLists.txt` and the `sdkconfig.defaults` file
  (step 3). If they are not correct, it prints what to add and stops. It does
  not change the project;
- writes `./sdkconfig.defaults.wendy` without the `CONFIG_PARTITION_TABLE_*`
  lines. `-o` cannot be used with `--app`;
- does the same checks as without `--app` (missing values, `valid: false`,
  ESP-IDF version);
- runs `idf.py [--preview] set-target <chip>` in the current folder, without
  `-D SDKCONFIG_DEFAULTS` (the line in `CMakeLists.txt` gives it).

`configure.py` does not do step 4. `CONFIG_WENDY_VERSION` is the version of
the wendy-lite checkout of `configure.py`, so pin `wendy_core` to the same
commit, or use `override_path` to this checkout for a local test:

```yaml
  wendy_core:
    override_path: "/path/to/wendy-lite/components/wendy_core"
```

### Native apps in CI

The workflow
[.github/workflows/native-apps.yml](../.github/workflows/native-apps.yml)
compiles each app of its `APPS` list with each variant of
[tests/build-variants/variants.yaml](../tests/build-variants/variants.yaml)
that has `native_apps: true`. A line of `APPS` is an app folder, optionally
followed by chips: the app is then compiled only with the variants of these
chips (for example `sensorlink-demo-source esp32c6`). Each build job, in the
`espressif/idf` container of the `idf_version` of the variant:

1. checks out the commit under test (the head of the pull request);
2. copies the app out of the checkout, so that no component of the checkout
   can stand in for the components from GitHub;
3. pins the wendy-lite git dependencies of the app copy to the commit under
   test;
4. runs `tools/configure.py --app <combination>` in the app copy, then
   `idf.py gen_project_binary` (with `--preview` when `idf_preview` is true).
