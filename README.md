# Velumora - Artifact

Velumora executes Windows x64 Portable Executable (PE) files, including x86 PE files through WOW64 (Windows 32-bit on Windows 64-bit), on Unicorn Engine without a running Windows system and records event logs. Faithful execution (the default) responds as Windows would; exploratory execution changes selected environment responses using a policy, a set of response rules. A baseline run is one faithful execution of a sample. The target is Windows 11 version 24H2 (OS build 26100.9457), x64.

This artifact runs two malware sets and compares results with published results from PFUZZER (IEEE EuroS&P 2025), a coverage-guided fuzzer for environment-sensitive Windows malware.

## Quick start

From the artifact root, follow [windows/README.md](windows/README.md) and copy the virtual machine (VM) output folder to `incoming/vm/`.
Request archives (password `infected`) via [Malware samples](#malware-samples); see [Troubleshooting](#troubleshooting) for failures.
```sh
# 1. Host
./setup.sh                                      # All 8 checks passed.
./setup.sh --check                              # All 8 checks passed.
# 2. Windows files
./prepare_windows.sh incoming/vm                # OK
# 3. smoke test: runs two benign Windows programs (find.exe, cmd.exe) instead of malware
./run.sh base smoke                             # OK: results in <folder>
./run.sh explore smoke                          # OK: results in <folder>
# 4. Samples
samples/check_samples.sh --zip <archive>         # OK; one set only: add --list samples/pfuzzer587.csv
# 5. Ten samples (estimate: about 1 h, ten 5-minute windows plus baseline)
./run.sh explore pfuzzer --limit 10             # OK: results in <folder>
./analyze.sh <folder>                            # OK: comparison in <folder>/compare; <folder> = folder printed by the previous command
# 6. Full sets (estimates: PFUZZER about 2 days; recent about 1.7 days)
./run.sh explore pfuzzer                        # OK: results in <folder>
./analyze.sh <folder>                            # OK: comparison in <folder>/compare
./run.sh explore recent                         # OK: results in <folder>; no comparison
```

## Requirements

- Linux x86-64. Tested on Ubuntu 22.04; Ubuntu 24.04 validation: _(to be completed)_
- Unprivileged Linux user namespaces for bubblewrap (bwrap), a systemd user manager (user@.service), and cgroup v2 with the memory and pids controllers delegated to user@.service.
- Host packages installed through apt by `setup.sh`: `bubblewrap zstd time curl git ca-certificates`. The base system must also provide systemd, util-linux and libc-bin.
- glibc >= 2.34 and libstdc++ providing `GLIBCXX_3.4.29` for the supplied binary.
- Setup installs uv 0.12.3 if uv is absent (under `~/.local/bin`), creates `.venv` with Python 3.13 and PyYAML 6.0.3, and clones the fixed version of the PFUZZER data into `third_party/pfuzzer/` (about 0.2 GB). Fixed versions are in [PINNED.txt](PINNED.txt).
- Python-based entry scripts prefer `.venv/bin/python`, otherwise `python3` >= 3.10. Set `PYTHON=/path/to/python` to override the interpreter.
- A Windows 11 version 24H2 (OS build 26100.9457), x64 VM, with ko-KR locale and ANSI code page 949; see [windows/README.md](windows/README.md).

## Time and disk

Disk figures are outputs only, excluding VM input and `ms/` (sizes listed in the VM row).

| Work | Time | Disk / conditions |
| --- | --- | --- |
| VM collection | _(to be completed)_ | VM output archive 8.8 GiB; extracted `ms/` 9.1 GiB |
| Prepare Windows files | 128 s | measured: keeps the input archive and extracted files |
| Smoke test: base / explore | 1.5 s / 105 s | About 12 MB per result folder; 2 workers |
| Ten samples (estimate) | About 1 h | Ten 5-minute exploration windows plus baseline work |
| Full `explore pfuzzer` (estimate) | About 2 days | About 80 GiB; measured baseline 587: 1 h 29 m (10 workers); exploration 587: 45 h 12 m, 75 GiB (12 workers) |
| Analyze 587 samples | 2 h 54 m | 12 jobs |
| Full `explore recent` (estimate) | About 1.7 days | About 40-100 GiB; measured exploration 360: 28 h 21 m, 26.5 GiB (8 workers); 140: 10 h 44 m, 26.8 GiB (12 workers) |

Exploration uses a fixed 300-second wall-clock window per sample (samples can finish early), so total time is roughly sample count x 5 minutes; fewer cores allow fewer executions per window (measured medians: 15 with 8 workers, 35.5 with 12 workers, on different subsets).
Always leave 50 GB free on the result filesystem in addition to the projected outputs; the free-space check uses this threshold (5 GB for the smoke test).

## Steps

### Setup

`./setup.sh` installs dependencies and runs eight checks. Rerun `./setup.sh --check` to inspect the host without installing anything. For a `[FAIL]` line, follow its `fix:` line and check again.

### Windows files

Follow [windows/README.md](windows/README.md), then `./prepare_windows.sh incoming/vm`. Exit codes are 0 (`OK`), 1 (`WARN: prepared with differences`), and 2 (`FAIL`). Inspect `ms/bin/windows_files_check.csv` and `ms/bin/reg_users_check.md` for differences.

Rerunning keeps extracted folders and prints `kept:`. Preparation builds `registry.snap` and `directories.snap` from the collected registry and folder tree; on a different VM their SHA-256 check prints `differs from the reference VM (expected for a different VM)`, which is normal. After preparation is complete, the `incoming/vm/` input folder may be deleted.

### Samples

See [samples/README.md](samples/README.md). The default sample root is `incoming/samples`; use `--samples DIR` with the sample checker and runner to select another root. For the checker, `--list CSV` (repeatable) checks only those lists.

### Run

```sh
./run.sh <mode> <configuration> [options]
```

| Argument / option | Meaning |
| --- | --- |
| `mode` | `base`: baseline runs only; `explore`: baseline runs plus exploration |
| `configuration` | `pfuzzer` (587), `recent` (500), or `smoke` (the smoke test: `System32/find.exe` and `SysWOW64/cmd.exe` from `ms/bin`) |
| `--limit N` | First N selected targets; N >= 1 |
| `--sha PREFIX` | Select by hash prefix; repeat to select more than one |
| `--samples DIR` | Sample root; default `incoming/samples`, ignored for the smoke test |
| `--out DIR` | Output folder; also selects a folder to resume |
| `--workers N` | Worker count, N >= 1; default max(1, floor(physical cores x share)) |
| `--share F` | Fraction of CPU cores and memory the run may use; 0 < F <= 1, default 0.8; total memory limit = RAM x F |
| `--dry-run` | Print the plan without executing it |

| Step | Work and limits |
| --- | --- |
| `round01` | Baseline run by `round_runner.py`, 180 s limit (smoke test: 60 s); omitted for `recent` |
| `round02` | Baseline run by `explore_async.py` with `empty`, a policy with no rules (faithful execution); records executed code blocks (`blocks.txt.zst`). Used for `explore` mode and `recent`; execution limit: 180 s (`pfuzzer`), 300 s (`recent`), 60 s (smoke test) |
| `round03` | Exploration in `explore` mode: generated policies `pNNN` (policy number NNN), a 300-second wall-clock window per sample (smoke test: 60 s), each execution within its time limit; reuses the round02 baseline |

Exit codes: 0 success, 1 step failure, 2 usage or prerequisite failure, 130 Ctrl-C.

### Analyze

```sh
./analyze.sh <results-dir> [--jobs N] [--benign-threshold F]
```

The default job count is max(1, floor(physical cores x 0.8)). Only PFUZZER is compared: `explore pfuzzer` must have completed round01 and round03. Analysis creates `compare/` and adds `## PFUZZER comparison` to `SUMMARY.md`, with Win/Tie/Both zero/Loss counts under three counting rules, which `SUMMARY.md` explains.

Analysis then creates `malicious-<F>/`: our items plus API calls outside the PFUZZER item list and system calls that fewer than a fraction F of benign programs call (default 0.05; 0 < F <= 1), with a `SUMMARY.md` subsection under the same three counting rules. A partial comparison is still counted.

Other configurations print `NOTE: ... nothing to compare.` and exit 0. A partial comparison prints `WARN` and exits 1. Rerunning prints `compare/ exists; reusing` and `malicious-<F>/ exists; reusing` and restores the summary section.

`benign/benign1000.csv` lists the 1,000 benign programs (SHA-256, Scoop bucket, app, file name, machine, subsystem); program files are not included. `benign/normal_table.csv` counts, for each API or system call name, the benign programs whose baseline run with the round01 settings of the `pfuzzer` configuration calls it. To rebuild it, run those programs with the same settings and run `Scripts/Script/malicious_count.py` with the arguments recorded in `logs/malicious-<F>.json`, replacing `--normal-table FILE` with `--normal DIR` (the folder of per-program `<sha256>/` log folders) and `--out` with a new folder, where it writes `normal_table.csv`. A rebuilt table can differ slightly.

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
    malicious-<F>.out / .err / .json           (after analysis)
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
  malicious-<F>/                             (benign-rate count)
  smoke_samples/                             (smoke only)
```

`run.json` records the binary hash, artifact revision, host, and settings; `sessions` has one entry per invocation of `run.sh`, containing step argv, exit status, and timestamps. `targets.csv` records selected samples. `SUMMARY.md` contains step results and counts. `meta.json` includes `exit_code`, `signal`, `timed_out`, `wall_s`, and `max_rss_kb`.

Read compressed event logs with `zstd -dc <events.jsonl.zst>`. Exploration keeps per-execution rows in `async-p.csv` and per-sample rows in `async-p-samples.csv`.

`<set>` is the `set` column of the sample list; `empty` and `pNNN` are the policy folders described in the Run table.

### Terms in tool output

| Field or output | Meaning |
| --- | --- |
| `async-p-samples.csv`: `end` | `budget`: execution-time budget reached; `wall`: wall-clock window ended; `exhausted`: no policies remain; `stop`: interrupted; blank: unfinished |
| `base_from` | `02`: round02 baseline reused; `run`: baseline executed again |
| `compare/standing.csv` | columns `standing`, `standing_copy`, `standing_fold` = the three rows of the SUMMARY.md comparison table, in order; values `win`, `tie`, `both0` (both zero), `lose` (loss). |
| `malicious-<F>/` | `normal_table.csv`: benign table used; `normal_names.csv`: benign rate per name (`malicious` = `yes` below F); `malicious_items.csv`: added items; `standing.csv`: per-sample counts and results; `summary.md`. In `malicious_items.csv`, `col` `나` = API calls outside the PFUZZER item list, `다` = system calls (`via`: `direct` or `api:<API>`). |
| Step log `done:` line | `stop=None`: normal completion; `stop=disk`: free-space limit reached; `stop=interrupt`: Ctrl-C. In exploration steps, `targets` and `ran` count executions |
| `판정: 통과` / `판정: 걸림 (CHECK <n>)` | Registry check passed / n checks flagged; see `ms/bin/reg_users_check.md` |

`Scripts/` is a fixed copy of the authors' analysis tools; its documents, `compare/summary.md`, `malicious-<F>/summary.md`, and `compare/` CSV headers are in Korean. English result tables are in `SUMMARY.md`.

## Troubleshooting

| Symptom | Cause | Action |
| --- | --- | --- |
| `[FAIL] user namespaces` on Ubuntu 24.04 | AppArmor can restrict unprivileged user namespaces | Follow the reported fix, commonly `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0` (resets at reboot). |
| `[FAIL] systemd user scope` | No usable user session | Log in directly or over ssh (not su/sudo); or run `sudo loginctl enable-linger "$USER"` and log in again, as the `fix:` line says. |
| `[FAIL] cgroup delegation` | User service lacks `memory pids` controllers | Run `sudo systemctl edit user@.service`; add `[Service]` and `Delegate=memory pids`; log out and in, as the `fix:` line says. |
| Exploration waits without starting work | Starts a new execution only when `MemAvailable >= 4 GiB + (1 - share) x MemTotal`; while at least one execution is running, CPU busy fraction must also be < share | Free memory or use `--share 0.95`; use `--workers N` to limit concurrency. |
| `FAIL: step ... exit 3`; the step log ends with `stop=disk` | Less than 50 GB free (5 GB for smoke) | Free disk space on the result filesystem, then resume. |
| VM tar fails; `prepare_windows.sh` warns that the checksum file is missing | The file list (`windows/windows_files.csv`) has 18 `*.etl` files; running Windows can lock them. Tar can return nonzero `tar_exit`, so no archive `.sha256` is written | Check `windows-files-tar.log` in the VM output. `prepare_windows.sh` can exit 1; inspect missing/different files in `ms/bin/windows_files_check.csv`. |
| Ctrl-C or an interrupted run | `run.sh` writes `SUMMARY.md` and exits 130; completed executions are kept; each rerun rewrites `logs/<step>.out/.err` and `SUMMARY.md` (`run.json` keeps every session) | Repeat the same command with `--out results/<folder>` (completed work is skipped; a `base` folder can continue with `explore`). A different configuration or target list fails with `existing output configuration or targets differ` (exit 2). Rerun `./analyze.sh <folder>` to restore the comparison section (on Ctrl-C it also exits 130; move an incomplete `compare/` or `malicious-<F>/` aside first). |
| `another run.sh is already running in this artifact folder` | Another runner uses this artifact root | Run only one `run.sh` per artifact folder. |
| `N samples missing; use samples/check_samples.sh` | Required files are absent from the chosen sample root | Import/verify the archive and check `--samples DIR`; see [samples/README.md](samples/README.md). |
| Counts differ slightly; `expected for a different VM` | Reviewer VM files and registry differ from the reference; exploration also depends on worker count | Inspect the preparation reports and `run.json`. Small differences in logs and counts are expected. |

## Repository layout

Directories and files created during setup or execution:

```text
ms/bin/win11-24H2-26100.9457-full/WINDOWS/...
incoming/
results/
.venv/
third_party/pfuzzer/
bin/CMakeCache.txt
```

Keep `bin/`, `benign/`, `ms/`, and `Scripts/` (with `Script/` and `event_schema/` side by side) in the artifact root; the tools locate each other by relative path.

`dev/` holds the script the authors used to build `windows/windows_files.csv`; it is not needed for evaluation.

## Malware samples

Sample files are available to reviewers on request as a password-protected archive hosted by the authors. The password is `infected`; the download link is provided through the submission system.

The PFUZZER set originates from the VirusTotal Academic feed and VX Underground, as documented in the PFUZZER authors' README. We obtained samples from MalwareBazaar and Triage, and some remaining samples from VirusShare. The recent malware set was obtained from MalwareBazaar, Triage, and VirusShare.

SHA-256 lists: [samples/pfuzzer587.csv](samples/pfuzzer587.csv) (587) and [samples/recent500.csv](samples/recent500.csv) (500).

## Isolation and resource limits

Each execution runs in a bubblewrap sandbox with no network, a read-only root, and only its output folder writable, inside a transient systemd scope unit (`systemd-run --user --scope`, 4 GiB memory limit). No Docker image is required.

## License

The artifact scripts and documentation are licensed under the MIT License; see [LICENSE](LICENSE), copyright Anonymous Authors.

The `pe_emulator` binary statically links Unicorn Engine 2.1.4, licensed under the GNU General Public License version 2 (GPLv2). Unicorn upstream source is available at [unicorn-engine/unicorn](https://github.com/unicorn-engine/unicorn), tag `2.1.4`. The [full GPLv2 text](https://www.gnu.org/licenses/old-licenses/gpl-2.0.html) is available from the GNU Project.

### Source code offer (GPLv2)

Under GPLv2 §3(b), we offer to provide any third party with a complete machine-readable copy of the corresponding source code for the distributed `pe_emulator` binary, under GPLv2, for a charge no more than the cost of physically performing source distribution. This written offer is valid for at least three years after distribution of the binary. During double-blind review, source requests should be made through the submission system.

License texts and notices for the third-party components included in the binary (Unicorn 2.1.4, its QEMU-derived and GLib-derived portions, and cppcore) are provided in [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES).
