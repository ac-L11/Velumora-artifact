#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
usage() {
    echo 'Usage: prepare_windows.sh <VM output folder>'
    echo 'Checks the files collected by windows/collect_windows.ps1 and extracts them into ms/bin.'
}
fail() { echo "FAIL: $*" >&2; exit 2; }
warn=0
warning() { echo "WARN: $*"; warn=1; }
trap 'echo "FAIL: unexpected command failure ($?)" >&2; exit 2' ERR
if [[ ${1:-} == -h || ${1:-} == --help ]]; then usage; exit 0; fi
[[ $# == 1 ]] || { usage; exit 2; }
INPUT=$(cd -- "$1" && pwd -P) || fail 'input folder missing'
PY=${PYTHON:-"$ROOT/.venv/bin/python"}
if [[ -z ${PYTHON:-} && ! -x "$PY" ]]; then PY=python3; fi
for tool in "$PY" tar sha256sum awk sort comm find df ldd; do
    command -v "$tool" >/dev/null || fail "missing tool: $tool"
done
"$PY" -B -c 'import sys; sys.exit(0 if sys.version_info >= (3,10) else 2)' || fail 'Python >= 3.10 required'
FULL="$ROOT/ms/bin/win11-24H2-26100.9457-full"
REG="$ROOT/ms/bin/win11-24H2-26100.9457-reg-users"
mkdir -p "$ROOT/ms/bin"
WORK=$(mktemp -d "$ROOT/ms/bin/.prepare.XXXXXX")
trap 'rm -rf -- "$WORK"' EXIT
# Keep archive members inside the destination, including link targets.
validate_archive() {
    "$PY" -B - "$1" <<'PYCODE'
import pathlib, sys, tarfile
with tarfile.open(sys.argv[1]) as archive:
    files = set()
    for member in archive:
        path = pathlib.PurePosixPath(member.name)
        if path.is_absolute() or '..' in path.parts or not (member.isfile() or member.isdir() or member.islnk()):
            raise SystemExit('FAIL: unsafe archive member: ' + member.name)
        if member.islnk() and member.linkname not in files:
            raise SystemExit('FAIL: hard link target is not an earlier file: ' + member.linkname)
        if member.isfile() or member.islnk():
            files.add(member.name)
PYCODE
}
if [[ -e "$FULL" ]]; then
    echo "kept: $FULL (remove this folder yourself to extract again)"
else
    [[ -f "$INPUT/windows-files.tar" ]] || fail 'windows-files.tar missing'
    if [[ -f "$INPUT/windows-files.tar.sha256" ]]; then
        (cd "$INPUT"; sha256sum -c windows-files.tar.sha256) || fail 'Windows archive checksum'
    else
        warning 'Windows archive checksum file missing'
    fi
    bytes=$(wc -c < "$INPUT/windows-files.tar")
    avail=$(df -B1 --output=avail "$WORK" | awk 'NR==2 {print $1}')
    (( avail >= bytes + 1073741824 )) || fail 'insufficient free space'
    validate_archive "$INPUT/windows-files.tar" || fail 'Windows archive validation'
    mkdir "$WORK/WINDOWS"
    tar -x -f "$INPUT/windows-files.tar" -C "$WORK/WINDOWS" --no-same-owner || fail 'Windows extraction'
    mkdir "$FULL"
    mv "$WORK/WINDOWS" "$FULL/WINDOWS"
fi
# Write a check list and compare actual filenames separately from file hashes.
"$PY" -B - "$ROOT/windows/windows_files.csv" "$WORK" <<'PYCODE'
import csv, pathlib, sys
rows = list(csv.DictReader(open(sys.argv[1], encoding='utf-8', newline='')))
work = pathlib.Path(sys.argv[2])
(work/'hashes').write_text(''.join(r['sha256']+'  '+r['path']+'\n' for r in rows))
(work/'listed').write_text(''.join(r['path']+'\n' for r in rows))
PYCODE
(cd "$FULL/WINDOWS"; sha256sum -c --quiet "$WORK/hashes") > "$WORK/hash_check" 2>&1 || true
find "$FULL/WINDOWS" -type f -printf '%P\n' | LC_ALL=C sort -T "$WORK" > "$WORK/actual"
LC_ALL=C sort -T "$WORK" "$WORK/listed" > "$WORK/listed_sorted"
LC_ALL=C comm -13 "$WORK/listed_sorted" "$WORK/actual" > "$WORK/extra"
if ! "$PY" -B - "$ROOT/windows/windows_files.csv" "$FULL/WINDOWS" "$WORK" "$ROOT/ms/bin/windows_files_check.csv" <<'PYCODE'
import collections, csv, pathlib, sys
source, windows, work, output = map(pathlib.Path, sys.argv[1:])
rows = list(csv.DictReader(source.open(encoding='utf-8', newline='')))
# sha256sum emits only failed names under --quiet. Use its exact filename prefix.
failed = (work/'hash_check').read_text(errors='replace').splitlines()
failed_names = {line.rsplit(': ', 1)[0] for line in failed if ': FAILED' in line}
counts = collections.Counter()
used = collections.Counter()
with output.open('w', encoding='utf-8', newline='') as handle:
    writer = csv.writer(handle, lineterminator='\n')
    writer.writerow(('path','status','used','class'))
    for row in rows:
        name = row['path']
        status = 'missing' if not (windows/name).is_file() else 'differ' if name in failed_names else 'same'
        counts[status] += 1
        if status != 'same':
            writer.writerow((name,status,row['used'],row['class']))
            used[status] += int(row['used'])
    extras = (work/'extra').read_text().splitlines()
    for name in extras:
        writer.writerow((name,'extra','',''))
print(f"listed={len(rows)} same={counts['same']} differ={counts['differ']} missing={counts['missing']} extra={len(extras)} used_differ={used['differ']} used_missing={used['missing']}")
sys.exit(int(bool(counts['differ'] or counts['missing'] or extras)))
PYCODE
then
    warning 'Windows files differ from windows/windows_files.csv; see ms/bin/windows_files_check.csv'
fi
mapfile -d '' bundles < <(find "$INPUT" -mindepth 1 -maxdepth 1 -type d -name '*-reg-users' -print0)
[[ ${#bundles[@]} == 1 ]] || fail 'expected exactly one registry collection folder (*-reg-users) in the input'
BUNDLE=${bundles[0]}
[[ ${BUNDLE##*/} == ${REG##*/} ]] || warning 'registry collection folder name differs from the reference VM'
if [[ -e "$REG" ]]; then
    echo "kept: $REG"
else
    mkdir "$WORK/reg"
    for file in reg-users.tar.gz reg-users.tar.gz.sha256 info.txt manifest.csv identity.csv; do
        cp -- "$BUNDLE/$file" "$WORK/reg/$file" || fail "missing registry input: $file"
    done
    if [[ -f "$BUNDLE/errors.log" ]]; then cp -- "$BUNDLE/errors.log" "$WORK/reg/errors.log"; fi
    (cd "$WORK/reg"; sha256sum -c reg-users.tar.gz.sha256) || fail 'registry archive checksum'
    validate_archive "$WORK/reg/reg-users.tar.gz" || fail 'registry archive validation'
    tar -x -z -f "$WORK/reg/reg-users.tar.gz" -C "$WORK/reg" --no-same-owner || fail 'registry extraction'
    mv "$WORK/reg" "$REG"
fi
if ! "$PY" -B "$ROOT/Scripts/Script/ref_reg_users.py" check "$REG" > "$ROOT/ms/bin/reg_users_check.md" 2>&1; then
    warning 'registry check differs; see ms/bin/reg_users_check.md'
fi
tail -n 1 "$ROOT/ms/bin/reg_users_check.md"
: > "$ROOT/ms/bin/snapshot_build.txt"
for kind in reg dir; do
    out=registry
    [[ $kind == reg ]] || out=directories
    "$PY" -B "$ROOT/Scripts/Script/${kind}_snapshot.py" build "$REG" --out "$REG/$out.snap" \
        --guest-source "$ROOT/windows/guest_identity.txt" --token-source "$ROOT/windows/guest_identity.txt" \
        >> "$ROOT/ms/bin/snapshot_build.txt" 2>&1 || fail "${out} snapshot build; see ms/bin/snapshot_build.txt"
done
expected=(fa8a4af5fea7ceb0010ceaeab7466440708d9ef24cf8d0fbc0feb0d2ec3a7b8a 3104f02b79bdba48c5d26e9e30d33e0e20829c5ec96973bd2db0f03f00308672)
index=0
for name in registry directories; do
    read -r digest rest < <(sha256sum "$REG/$name.snap")
    if [[ $digest == "${expected[index]}" ]]; then
        echo "$name.snap SHA-256 $digest: matches the reference VM"
    else
        echo "$name.snap SHA-256 $digest: differs from the reference VM (expected for a different VM)"
    fi
    index=$((index + 1))
done
printf '%s\n' '# Paths read by the runner.' "EMU_SYSTEM32_DIR:PATH=$FULL/WINDOWS/System32" \
    "EMU_NLS_DIR:PATH=$FULL/WINDOWS/System32" > "$ROOT/bin/CMakeCache.txt"
"$PY" -B -c 'import sys; sys.dont_write_bytecode=True; sys.path.insert(0,sys.argv[1]+"/Scripts/Script"); import round_runner as r; paths=r.check_emulator(sys.argv[1]+"/bin/pe_emulator"); print("runner check passed: "+str(len(r.dump_mounts(*paths)))+" read-only mounts")' "$ROOT" || fail 'runner check'
ldd "$ROOT/bin/pe_emulator" > "$WORK/ldd" 2>&1 || fail 'ldd failed'
if grep -q 'not found' "$WORK/ldd"; then cat "$WORK/ldd"; fail 'missing shared library'; fi
if (( warn )); then echo 'WARN: prepared with differences'; exit 1; fi
echo OK
