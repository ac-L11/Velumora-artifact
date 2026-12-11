# Velumora — Artifact

Velumora is an emulator that executes Windows x64 PE files, including x86 PE files through WoW64, on Unicorn without a running Windows system and records event logs. It supports faithful execution (the default) and exploratory execution, which changes environment responses according to a policy. The emulated target is Windows 11 24H2, OS build 26100.9457, x64.

## Contents

- [Quick start](#quick-start)
- [Requirements](#requirements)
- [Time and disk](#time-and-disk)
- [Steps](#steps)
- [Results](#results)
- [Troubleshooting](#troubleshooting)
- [Repository layout](#repository-layout)
- [What is not included](#what-is-not-included)
- [Malware samples](#malware-samples)
- [Isolation and resource limits](#isolation-and-resource-limits)
- [License](#license)

## Quick start

From the artifact root, follow [windows/README.md](windows/README.md) and copy the VM output folder to `incoming/vm/`.
Request archives (password `infected`) via [Malware samples](#malware-samples); see [Troubleshooting](#troubleshooting) for failures.
```sh
# 1. Host
./setup.sh                                      # All 8 checks passed.
./setup.sh --check                              # All 8 checks passed.
# 2. Windows files
./prepare_windows.sh incoming/vm                # OK
# 3. Smoke (no malware samples)
./run.sh base smoke                             # OK: results in <folder>
./run.sh explore smoke                          # OK: results in <folder>
# 4. Samples
samples/check_samples.sh --zip <archive>         # OK; one set only: add --list samples/pfuzzer587.csv
# 5. Ten samples (estimate: about 1 h, ten 5-minute windows plus baseline)
./run.sh explore pfuzzer --limit 10             # OK: results in <folder>
./analyze.sh <folder>                            # OK: comparison in <folder>/compare; use the printed PFUZZER folder
# 6. Full sets (estimates: PFUZZER about 2 days; recent about 1.7 days)
./run.sh explore pfuzzer                        # OK: results in <folder>
./analyze.sh <folder>                            # OK: comparison in <folder>/compare; use the printed PFUZZER folder
./run.sh explore recent                         # OK: results in <folder>; no comparison
```

## Requirements

- Linux x86-64. Tested on Ubuntu 22.04; Ubuntu 24.04 validation: _(to be completed)_
- Unprivileged user namespaces for bubblewrap, a systemd user session, and cgroup v2 with `memory pids` delegated to the user service.
- Host packages installed through apt by `setup.sh`: `bubblewrap zstd time curl git ca-certificates`. The base system must also provide systemd, util-linux and libc-bin.
- glibc >= 2.34 and libstdc++ providing `GLIBCXX_3.4.29` for the supplied binary.
- Setup installs uv 0.12.3 if uv is absent (under `~/.local/bin`), creates `.venv` with Python 3.13 and PyYAML 6.0.3, and clones the pinned PFUZZER data into `third_party/pfuzzer/` (about 0.2 GB). Pins are in [PINNED.txt](PINNED.txt).
- Python-based entry scripts prefer `.venv/bin/python`, otherwise `python3` >= 3.10. Set `PYTHON=/path/to/python` to override the interpreter.
- A Windows 11 24H2 VM, OS build 26100.9457, x64, with ko-KR locale and ANSI code page 949; see [windows/README.md](windows/README.md).

## Time and disk

Disk figures are outputs only, excluding VM input and `ms/` (sizes listed in the VM row).

| Work | Time | Disk / conditions |
| --- | --- | --- |
| VM collection | _(to be completed)_ | VM output archive 8.8 GiB; extracted `ms/` 9.1 GiB |
| Prepare Windows files | 128 s | measured: keeps the input archive and extracted files |
| Smoke: base / explore / repeat explore | 1.5 s / 105 s / 15.7 s | measured: about 12 MB per result folder; 2 workers, share 0.95, busy 16-core host |
| Ten samples (estimate) | About 1 h | Ten 5-minute exploration windows plus baseline work |
| Full `explore pfuzzer` (estimate) | About 2 days | About 80 GiB; round01 and round02 about 1.5 h each, plus round03; measured: baseline 587: 1 h 29 m, 2.3 GiB, 16 cores, 10 workers; exploration 587: 45 h 12 m, 75 GiB (131 MiB/sample), 12 workers |
| Analyze 587 samples | 2 h 54 m | measured: 12 jobs, alongside another comparison |
| Full `explore recent` (estimate) | About 1.7 days | About 40-100 GiB; measured: baseline 360: 2 h 03 m, 2.3 GiB, 8 cores, 14 GB RAM, 8 workers; exploration 360: 28 h 21 m, 26.5 GiB (75.5 MiB/sample), same host; exploration 140: 10 h 44 m, 26.8 GiB (195.8 MiB/sample), 16 cores, 46 GB RAM, 12 workers |

Exploration uses a fixed 300-second window per sample: elapsed time is approximately sample count x 5 minutes, largely independent of core count (samples can finish early).
Fewer cores allow fewer executions within a window: measured median policy executions per sample were 15 with 8 workers and 35.5 with 12 workers, on different sample subsets.
Always leave 50 GB free on the result filesystem in addition to the projected outputs; the disk guard uses this threshold (5 GB for smoke).

## Steps

### Setup

`./setup.sh` installs dependencies and runs eight checks. Rerun `./setup.sh --check` to inspect the host without installing anything. For a `[FAIL]` line, follow its `fix:` line and check again.

### Windows files

Follow [windows/README.md](windows/README.md), then `./prepare_windows.sh incoming/vm`. Exit codes are 0 (`OK`), 1 (`WARN: prepared with differences`), and 2 (`FAIL`). Inspect `ms/bin/windows_files_check.csv` and `ms/bin/reg_users_check.md` for differences.

Rerunning keeps extracted folders and prints `kept:`. Snapshot checks print `reference snapshot matches` or `expected for another VM`; the latter is normal for a different VM. After preparation is complete, the `incoming/vm/` input folder may be deleted.

### Samples

See [samples/README.md](samples/README.md). The default sample root is `incoming/samples`; use `--samples DIR` with the sample checker and runner to select another root. For the checker, `--list CSV` (repeatable) checks only those lists.

### Run

```sh
./run.sh <mode> <configuration> [options]
```

| Argument / option | Meaning |
| --- | --- |
| `mode` | `base` or `explore` |
| `configuration` | `pfuzzer` (587), `recent` (500), or `smoke` (2 Windows utilities) |
| `--limit N` | First N selected targets; N >= 1 |
| `--sha PREFIX` | Select by hash prefix; repeat to select more than one |
| `--samples DIR` | Sample root; default `incoming/samples`, ignored for smoke |
| `--out DIR` | Output folder; also selects a folder to resume |
| `--workers N` | Worker count, N >= 1; default max(1, floor(physical cores x share)) |
| `--share F` | 0 < F <= 1, default 0.8; total memory limit = RAM x F; also gates CPU and memory availability |
| `--dry-run` | Print the plan without executing it |

| Configuration / mode | Stages and limits |
| --- | --- |
| `base pfuzzer` | round01: runner baseline, 180 s per execution |
| `explore pfuzzer` | round01 + round02: one `empty` exploration baseline, 180 s + round03: 300 s wall-clock window/sample, 180 s policy execution cap, reusing round02 |
| `base recent` | round02: one `empty` baseline, 300 s |
| `explore recent` | round02 + round03: 300 s window/sample, 300 s policy execution cap |
| `base smoke` / `explore smoke` | Same stages as PFUZZER, with 60 s limits and windows; uses prepared `ms/bin` copies of `System32/find.exe` and `SysWOW64/cmd.exe` |

Exit codes: 0 success, 1 stage failure, 2 usage or prerequisite failure, 130 Ctrl-C.

### Analyze

```sh
./analyze.sh <results-dir> [--jobs N]
```

The default job count is max(1, floor(physical cores x 0.8)). Only PFUZZER is compared: `explore pfuzzer` must have completed round01 and round03. Analysis creates `compare/` and adds `## PFUZZER comparison` to `SUMMARY.md`, with win/tie/both-zero/loss counts under three rules: `standing` (baseline union exploration), `standing_copy` (also self-copy child calls), and `standing_fold` (also folds address variants).

Other configurations print `NOTE: ... nothing to compare.` and exit 0. A partial comparison prints `WARN` and exits 1. Rerunning prints `compare/ exists; reusing` and restores the summary section.

## Results

```text
results/<configuration>-<mode>-<UTC>/
  run.json
  targets.csv
  SUMMARY.md
  logs/
    run.log
    <step>.out / <step>.err
    compare.out / compare.err / compare.json   (after analysis)
  runs/
    round01/<set>/<sha256>/
      events.jsonl.zst / diag.log.zst
      meta.json / time.txt / stdout.txt / stderr.txt
    round02/<set>/<sha256>/empty/
    round03/<set>/<sha256>/<empty|pNNN>/
      (same files, plus blocks.txt.zst)
    round03/policies/
  explore/
    round02/async-p.csv / async-p-samples.csv
    round03/async-p.csv / async-p-samples.csv
  compare/                                   (PFUZZER analysis)
  smoke_samples/                             (smoke only)
```

`run.json` records the binary hash, artifact revision, host, settings, and each session's stage argv, exit status and timestamps. `targets.csv` records selected samples. `SUMMARY.md` contains stage results and counts. `meta.json` includes `exit_code`, `signal`, `timed_out`, `wall_s`, and `max_rss_kb`.

Read compressed event logs with `zstd -dc <events.jsonl.zst>`. Exploration keeps per-execution rows in `async-p.csv` and per-sample rows in `async-p-samples.csv`; `end` is `budget`, `wall`, `exhausted`, or `cap`, and blank means unfinished. Round02 also has `blocks.txt.zst`; round03 reuses its `empty` baseline.

Documents inside `Scripts/`, tool `.out` files, and `compare/summary.md` are in Korean (fixed tool copies). The English result tables are in `SUMMARY.md`.

## Troubleshooting

| Symptom | Cause | Action |
| --- | --- | --- |
| `[FAIL] user namespaces` on Ubuntu 24.04 | AppArmor can restrict unprivileged user namespaces | Follow the reported fix, commonly `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0` (resets at reboot). |
| `[FAIL] systemd user scope` | No usable user session | Log in directly or over ssh (not su/sudo); or run `sudo loginctl enable-linger "$USER"` and log in again, as the `fix:` line says. |
| `[FAIL] cgroup delegation` | User service lacks `memory pids` controllers | Run `sudo systemctl edit user@.service`; add `[Service]` and `Delegate=memory pids`; log out and in, as the `fix:` line says. |
| Exploration waits without starting work | Memory gate: a new execution requires `MemAvailable >= 4 GiB + (1 - share) x MemTotal`; after the first active slot, CPU busy fraction must also be < share | Free memory or use `--share 0.95`; use `--workers N` to limit concurrency. Smoke on a busy host also needed share 0.95. |
| `FAIL: step ... exit 3`; the step log ends with `stop=disk` | Less than 50 GB free (5 GB for smoke) | Free disk space on the result filesystem, then resume. |
| VM tar fails; prepare warns that the checksum file is missing | The inventory has 18 `*.etl` files (5 with `used=1`); running Windows can lock them. Tar can return nonzero `tar_exit`, so no archive `.sha256` is written | Check `windows-files-tar.log` in the VM output. Prepare can exit 1; inspect missing/different files in `ms/bin/windows_files_check.csv`. |
| Prepare prints `판정: 통과` or `판정: 걸림 (CHECK <n>)` | The fixed registry checker prints Korean | The first means registry check passed; the second means n checks were flagged. Read `ms/bin/reg_users_check.md`. |
| Copied tool tests report 10 errors | Ten tests read author development files omitted from the artifact | For `cd Scripts && ../.venv/bin/python -B -m unittest discover -s Script -p 'test_*.py'`, the known result is `Ran 1170 tests` and `FAILED (errors=10)`. Other failures need investigation. |
| A run was interrupted; older logs or comparison section disappeared on resume | Completed executions are reusable; each session rewrites `logs/<step>.out/.err` and `SUMMARY.md` | Repeat the same command with `--out results/<folder>`. Completed work is skipped; a base folder can be extended with explore. Different configuration or targets cause `existing output configuration or targets differ` (exit 2). Rerun `./analyze.sh <folder>` to restore the comparison section; session metadata remains in `run.json`. |
| Ctrl-C | The active stage is stopped; run writes `SUMMARY.md` and exits 130 | Resume the run. Analysis also exits 130: rerun it; if it reports an incomplete `compare/`, move that folder aside first. |
| `another run holds the artifact lock` | Another runner uses this artifact root | Run only one `run.sh` per artifact folder. |
| `N samples missing; use samples/check_samples.sh` | Required files are absent from the chosen sample root | Import/verify the archive and check `--samples DIR`; see [samples/README.md](samples/README.md). |
| Counts differ slightly; `expected for another VM` | Reviewer VM files and registry differ from the reference; exploration also depends on worker count | Inspect the preparation reports and `run.json`. Small differences in logs and counts are expected. |

## Repository layout

Tracked files:

```text
README.md
LICENSE
PINNED.txt
THIRD_PARTY_NOTICES
setup.sh
prepare_windows.sh
run.sh
analyze.sh
windows/                 (VM collector, inventory, instructions)
samples/                 (hash lists, checker, instructions)
bin/pe_emulator
Scripts/
  Script/
  event_schema/
dev/                     (maintainer inventory builder)
.gitignore
```

Directories and files created during setup or execution:

```text
ms/bin/win11-24H2-26100.9457-full/WINDOWS/...
incoming/
results/
.venv/
third_party/pfuzzer/
bin/CMakeCache.txt
```

The emulator searches upward from its binary directory for `ms/bin/...`; keep `bin/` and `ms/` under the same artifact root. The two directories inside `Scripts/` must remain siblings because the tools locate `event_schema/` relative to `Script/`.

## What is not included

- Microsoft Windows files and registry data: reviewers extract these from their own VM. `prepare_windows.sh` checks them against the file-by-file SHA-256 list `windows/windows_files.csv`.
- Malware sample files: only SHA-256 lists and provenance are published; see [Malware samples](#malware-samples).
- Emulator source code: the emulator is distributed as a binary, with the source code offer below.
- Docker images: execution uses host-side isolation as described below.

## Malware samples

Sample files are available to reviewers on request as a password-protected archive hosted by the authors. The password is `infected`; the download link is provided through the submission system.

The PFUZZER set originates from the VirusTotal Academic feed and VX Underground, as documented in the PFUZZER authors' README. We obtained samples from MalwareBazaar and Triage, and some remaining samples from VirusShare. The recent malware set was obtained from MalwareBazaar, tri.age, and VirusShare.

SHA-256 list file:

[samples/pfuzzer587.csv](samples/pfuzzer587.csv) (587) and [samples/recent500.csv](samples/recent500.csv) (500).

## Isolation and resource limits

Each execution runs in its own bubblewrap sandbox, a `systemd-run --user` scope, and process limits enforced by `prlimit`. No Docker image is required. Exploration defaults to 80% of physical CPU cores and 80% of RAM.

Bubblewrap uses `--unshare-all` (including no network), `--clearenv`, and `--cap-drop ALL`. Inputs are bound read-only, the root is remounted read-only, and only the execution output directory is writable. `prlimit` sets `--fsize` to 2 GiB per log file, `--core=0`, and `--cpu` to the execution timeout plus 10 seconds. Each systemd user scope sets `MemoryMax` to 4 GiB, `MemorySwapMax=0`, and `TasksMax` (16 by default). The round slice additionally limits aggregate `MemoryMax` to RAM x share.

## License

The artifact scripts and documentation are licensed under the MIT License; see [LICENSE](LICENSE), copyright Anonymous Authors.

The `pe_emulator` binary statically links Unicorn 2.1.4, licensed under GPLv2. Unicorn upstream source is available at [unicorn-engine/unicorn](https://github.com/unicorn-engine/unicorn), tag `2.1.4`. The [full GPLv2 text](https://www.gnu.org/licenses/old-licenses/gpl-2.0.html) is available from the GNU Project.

### Source code offer (GPLv2)

Under GPLv2 §3(b), we offer to provide any third party with a complete machine-readable copy of the corresponding source code for the distributed `pe_emulator` binary, under GPLv2, for a charge no more than the cost of physically performing source distribution. This written offer is valid for at least three years after distribution of the binary. During double-blind review, source requests should be made through the submission system.

License texts and notices for the third-party components included in the binary (Unicorn 2.1.4, its QEMU-derived and GLib-derived portions, and cppcore) are provided in [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES).
