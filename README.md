# Velumora — Artifact

Velumora is an emulator that executes Windows x64 PE files, including x86 PE files through WoW64, on Unicorn without a running Windows system and records event logs. It supports faithful execution (the default) and exploratory execution, which changes environment responses according to a policy. The emulated target is Windows 11 24H2, OS build 26100.9457, x64.

## Contents

- [Repository layout](#repository-layout)
- [What is not included](#what-is-not-included)
- [Malware samples](#malware-samples)
- [Requirements](#requirements)
- [Isolation and resource limits](#isolation-and-resource-limits)
- [License](#license)
- [Steps](#steps)

## Repository layout

Tracked files:

```text
README.md
LICENSE
PINNED.txt
THIRD_PARTY_NOTICES
bin/pe_emulator
Scripts/
  Script/
  event_schema/
setup.sh                 (added in a later revision)
run.sh                   (added in a later revision)
<VM collection script>.ps1 (added in a later revision)
```

Directories and files created during setup or execution:

```text
ms/bin/win11-24H2-26100.9457-full/WINDOWS/…
incoming/
results/
.venv/
third_party/
```

The emulator searches upward from its binary directory for `ms/bin/…`; keep `bin/` and `ms/` under the same artifact root. The two directories inside `Scripts/` must remain siblings because the tools locate `event_schema/` relative to `Script/`.

## What is not included

- Microsoft Windows files and registry data: reviewers extract these from their own VM. A file-by-file SHA-256 list will be used to verify the same build.
- Malware sample files: only SHA-256 lists and provenance are published; see [Malware samples](#malware-samples).
- Emulator source code: the emulator is distributed as a binary, with the source code offer below.
- Docker images: execution uses host-side isolation as described below.

## Malware samples

Sample files are available to reviewers on request as a password-protected archive hosted by the authors. The password is `infected`; the download link is provided through the submission system.

The PFUZZER set originates from the VirusTotal Academic feed and VX Underground, as documented in the PFUZZER authors' README. We obtained samples from MalwareBazaar and Triage, and some remaining samples from VirusShare. The recent malware set was obtained from MalwareBazaar, tri.age, and VirusShare.

SHA-256 list file:

_(to be completed)_

## Requirements

- Linux x86-64. Tested on Ubuntu 22.04; Ubuntu 24.04 validation: _(to be completed)_
- Unprivileged user namespaces for bubblewrap, and a systemd user session.
- Host packages: `bubblewrap zstd time curl git ca-certificates` (to be installed through apt by `setup.sh`).
- Python ≥ 3.10 for `Scripts/`, using only the standard library.
- uv and Python 3.13 for the behavior-analysis tools.
- A Windows 11 24H2 VM, OS build 26100.9457, x64, for extracting Windows files and registry data.

Disk space and expected runtime:

_(to be completed)_

## Isolation and resource limits

Each execution runs in its own bubblewrap sandbox, a `systemd-run --user` scope, and process limits enforced by `prlimit`. No Docker image is required. Exploration defaults to 80% of physical CPU cores and 80% of RAM.

Further details:

_(to be completed)_

## License

The artifact scripts and documentation are licensed under the MIT License; see [LICENSE](LICENSE), copyright Anonymous Authors.

The `pe_emulator` binary statically links Unicorn 2.1.4, licensed under GPLv2. Unicorn upstream source is available at [unicorn-engine/unicorn](https://github.com/unicorn-engine/unicorn), tag `2.1.4`. The [full GPLv2 text](https://www.gnu.org/licenses/old-licenses/gpl-2.0.html) is available from the GNU Project.

### Source code offer (GPLv2)

Under GPLv2 §3(b), we offer to provide any third party with a complete machine-readable copy of the corresponding source code for the distributed `pe_emulator` binary, under GPLv2, for a charge no more than the cost of physically performing source distribution. This written offer is valid for at least three years after distribution of the binary. During double-blind review, source requests should be made through the submission system.

License texts and notices for the third-party components included in the binary (Unicorn 2.1.4, its QEMU-derived and GLib-derived portions, and cppcore) are provided in [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES).

## Steps

### Setup

_(to be completed)_

### Windows files

_(to be completed)_

### Samples

_(to be completed)_

### Run: base / explore / smoke

_(to be completed)_

### Results

_(to be completed)_
