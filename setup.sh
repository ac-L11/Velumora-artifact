#!/usr/bin/env bash
# Prepare the host: ./setup.sh; inspect only: ./setup.sh --check; help: -h.
# Safe to rerun. Sudo is used only when apt packages are missing.
set -euo pipefail
UV_VERSION=0.12.3
PYTHON_VERSION=3.13
PYYAML_VERSION=6.0.3
PACKAGES=(bubblewrap zstd time curl git ca-certificates)
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

usage() {
  printf 'Usage: %s [--check | -h | --help]\n' "${0##*/}"
  printf 'No options: install missing packages, uv, Python 3.13, PyYAML and the PFUZZER data at the commit in PINNED.txt, then run the checks.\n'
  printf '%s\n' '--check: inspect only; no writes or sudo.'
}
ok() {
  printf '[ OK ] %s: %s\n' "$1" "$2"
}
fail() {
  printf '[FAIL] %s: %s\n       fix: %s\n' "$1" "$2" "$3"
  return 1
}
install_packages() {
  printf '==> Host packages\n'
  local package status missing=() elevate=()
  if ! command -v dpkg-query >/dev/null || ! command -v apt-get >/dev/null; then
    printf 'Install with your package manager: %s\n' "${PACKAGES[*]}"
    return 0
  fi
  for package in "${PACKAGES[@]}"; do
    status=$(dpkg-query -W -f='${db:Status-Abbrev}' "$package" 2>/dev/null) || status=''
    [[ $status == ii* ]] || missing+=("$package")
  done
  if ((${#missing[@]} == 0)); then
    printf 'Host packages already installed.\n'
    return 0
  fi
  ((EUID == 0)) || elevate=(sudo)
  "${elevate[@]}" apt-get update
  "${elevate[@]}" apt-get install -y --no-install-recommends "${missing[@]}"
}
install_uv() {
  printf '==> uv\n'
  if UV=$(command -v uv); then return 0; fi
  UV="$HOME/.local/bin/uv"
  [[ -x $UV ]] && return 0
  curl -LsSf "https://astral.sh/uv/${UV_VERSION}/install.sh" |
    env UV_INSTALL_DIR="$HOME/.local/bin" UV_NO_MODIFY_PATH=1 sh
}
make_venv() {
  printf '==> Python virtual environment\n'
  local version=''
  if [[ -x $ROOT/.venv/bin/python ]]; then
    version=$("$ROOT/.venv/bin/python" -I -c 'import sys; print("%d.%d" % sys.version_info[:2])') || version=''
  fi
  if [[ $version == "$PYTHON_VERSION" ]]; then
    printf 'Python %s virtual environment already installed.\n' "$version"
  else
    "$UV" venv --clear --python "$PYTHON_VERSION" "$ROOT/.venv"
  fi
  local pyyaml=''
  pyyaml=$("$ROOT/.venv/bin/python" -I -c 'import yaml; print(yaml.__version__)' 2>/dev/null) || pyyaml=''
  if [[ $pyyaml == "$PYYAML_VERSION" ]]; then
    printf 'PyYAML %s already installed.\n' "$pyyaml"
  else
    "$UV" pip install --python "$ROOT/.venv/bin/python" "pyyaml==$PYYAML_VERSION"
  fi
}
pfuzzer_pin() {
  local line
  PFUZZER_URL='' PFUZZER_REV=''
  [[ -r $ROOT/PINNED.txt ]] || return 1
  while IFS= read -r line; do
    if [[ $line == 'PFUZZER dataset and results: '* ]]; then
      PFUZZER_URL=${line#*: }
      IFS= read -r line || :
      [[ $line =~ ^Commit:\ ([[:xdigit:]]{40})$ ]] && PFUZZER_REV=${BASH_REMATCH[1],,}
      break
    fi
  done < "$ROOT/PINNED.txt"
  [[ -n $PFUZZER_URL && -n $PFUZZER_REV ]]
}
install_pfuzzer() {
  printf '==> PFUZZER data\n'
  local dir="$ROOT/third_party/pfuzzer" actual
  pfuzzer_pin || { printf 'PFUZZER entry missing in PINNED.txt; skipping.\n'; return 0; }
  if [[ ! -e $dir ]]; then
    mkdir -p "${dir%/*}"
    git clone "$PFUZZER_URL" "$dir"
  fi
  if [[ ! -e $dir/.git ]]; then
    printf '%s exists but is not a git clone; move it aside and rerun\n' "$dir"
    return 1
  fi
  actual=$(git -C "$dir" rev-parse HEAD)
  if [[ $actual == "$PFUZZER_REV" ]]; then
    printf 'PFUZZER already at %s\n' "${PFUZZER_REV:0:12}"
    return 0
  fi
  if ! git -C "$dir" cat-file -e "$PFUZZER_REV^{commit}" 2>/dev/null; then
    git -C "$dir" fetch origin
  fi
  git -C "$dir" -c advice.detachedHead=false checkout --detach "$PFUZZER_REV"
}
check_pfuzzer() {
  local dir="$ROOT/third_party/pfuzzer" actual changes
  pfuzzer_pin || { fail 'PFUZZER data' 'entry missing in PINNED.txt' 'git checkout -- PINNED.txt'; return 1; }
  [[ -e $dir ]] || { fail 'PFUZZER data' 'missing' './setup.sh'; return 1; }
  [[ -e $dir/.git ]] || { fail 'PFUZZER data' 'not a git clone' 'move third_party/pfuzzer aside, then ./setup.sh'; return 1; }
  actual=$(git -C "$dir" rev-parse HEAD) || actual=''
  if [[ $actual != "$PFUZZER_REV" ]]; then
    fail 'PFUZZER data' 'commit mismatched' './setup.sh'
    return 1
  fi
  if ! changes=$(git -C "$dir" --no-optional-locks status --porcelain --untracked-files=no) || [[ -n $changes ]]; then
    fail 'PFUZZER data' 'tracked files changed or status failed' 'git -C third_party/pfuzzer checkout -- .'
    return 1
  fi
  if [[ ! -d $dir/samples ]]; then
    fail 'PFUZZER data' 'samples folder missing at the fixed version' 'git checkout -- PINNED.txt'
    return 1
  fi
  ok 'PFUZZER data' "commit ${PFUZZER_REV:0:12}, clean"
}
check_platform() {
  local PRETTY_NAME=unknown
  [[ ! -r /etc/os-release ]] || source /etc/os-release
  if [[ $(uname -s) == Linux && $(uname -m) == x86_64 ]]; then
    ok 'platform' "$PRETTY_NAME (Linux x86_64)"
  else
    fail 'platform' "$PRETTY_NAME" 'Linux x86-64 host needed (tested on Ubuntu 22.04)'
  fi
}
check_tools() {
  local tool missing=()
  for tool in bwrap systemd-run systemctl prlimit zstd ldd curl git; do
    command -v "$tool" >/dev/null || missing+=("$tool")
  done
  [[ -x /usr/bin/time ]] || missing+=(/usr/bin/time)
  [[ -r /etc/ssl/certs/ca-certificates.crt ]] || missing+=(/etc/ssl/certs/ca-certificates.crt)
  if ((${#missing[@]} == 0)); then
    ok 'host tools' 'all required tools and CA certificates available'
  else
    fail 'host tools' "missing: ${missing[*]}" './setup.sh; base system also needs systemd, util-linux and libc-bin'
  fi
}
check_userns() {
  local error fix='enable unprivileged user namespaces for bubblewrap' value
  if error=$(bwrap --unshare-all --die-with-parent --new-session --cap-drop ALL --ro-bind / / --proc /proc /usr/bin/true 2>&1); then
    ok 'user namespaces' 'bubblewrap probe passed'
    return 0
  fi
  if [[ -r /proc/sys/kernel/apparmor_restrict_unprivileged_userns ]] &&
    read -r value < /proc/sys/kernel/apparmor_restrict_unprivileged_userns && [[ $value == 1 ]]; then
    fix='sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0 (resets at reboot)'
  elif [[ -r /proc/sys/kernel/unprivileged_userns_clone ]] &&
    read -r value < /proc/sys/kernel/unprivileged_userns_clone && [[ $value == 0 ]]; then
    fix='sudo sysctl -w kernel.unprivileged_userns_clone=1'
  fi
  fail 'user namespaces' "${error%%$'\n'*}" "$fix"
}
check_systemd() {
  local error
  if error=$(systemd-run --user --scope -q true 2>&1); then
    ok 'systemd user scope' 'user scope probe passed'
  else
    fail 'systemd user scope' "${error%%$'\n'*}" 'log in directly or over ssh (not su/sudo); or run sudo loginctl enable-linger "$USER" and log in again'
  fi
}
check_cgroup() {
  local uid controllers='' path
  uid=$(id -u)
  path="/sys/fs/cgroup/user.slice/user-$uid.slice/user@$uid.service/cgroup.controllers"
  if [[ -r $path ]]; then read -r controllers < "$path" || :; fi
  if [[ " $controllers " == *' memory '* && " $controllers " == *' pids '* ]]; then
    ok 'cgroup delegation' "$controllers"
  else
    fail 'cgroup delegation' "memory and pids required in $path (cgroup v2)" 'sudo systemctl edit user@.service; add [Service] and Delegate=memory pids; log out and in'
  fi
}
check_venv() {
  local version='missing or unusable' pyyaml='missing or unusable'
  if [[ -x $ROOT/.venv/bin/python ]]; then
    version=$("$ROOT/.venv/bin/python" -I -c 'import sys; print(sys.version.split()[0])') || version='unusable'
    pyyaml=$("$ROOT/.venv/bin/python" -I -c 'import yaml; print(yaml.__version__)' 2>/dev/null) || pyyaml='missing or unusable'
    if [[ ${version%.*} == "$PYTHON_VERSION" && $pyyaml == "$PYYAML_VERSION" ]]; then
      ok 'Python 3.13 environment' "$version, PyYAML $pyyaml"
      return 0
    fi
  fi
  fail 'Python 3.13 environment' "$version, PyYAML $pyyaml" './setup.sh'
}
check_binary() {
  local binary="$ROOT/bin/pe_emulator" line pinned='' actual libs
  local restore='git checkout -- bin/pe_emulator (or a fresh clone)'
  [[ -f $binary ]] || { fail 'emulator binary' 'missing' "$restore"; return 1; }
  [[ -x $binary ]] || { fail 'emulator binary' 'not executable' 'chmod +x bin/pe_emulator'; return 1; }
  if [[ -r $ROOT/PINNED.txt ]]; then
    while IFS= read -r line; do
      if [[ $line == 'Emulator binary: pe_emulator' ]]; then
        IFS= read -r line || :
        [[ $line =~ ^SHA-256:\ ([[:xdigit:]]{64})$ ]] && pinned=${BASH_REMATCH[1],,}
        break
      fi
    done < "$ROOT/PINNED.txt"
  fi
  actual=$(sha256sum "$binary") || actual=''
  if [[ -z $pinned || ${actual%% *} != "$pinned" ]]; then
    fail 'emulator binary' 'SHA-256 missing or mismatched against PINNED.txt' "$restore"
    return 1
  fi
  if ! libs=$(ldd "$binary" 2>&1) || [[ $libs == *'not found'* ]]; then
    fail 'emulator binary' 'shared libraries missing or ldd failed' 'needs glibc >= 2.34 and libstdc++ with GLIBCXX_3.4.29 (Ubuntu 22.04 or later)'
    return 1
  fi
  ok 'emulator binary' 'executable, SHA-256 verified, shared libraries found'
}
run_checks() {
  local check total=0 failed=0
  for check in platform tools userns systemd cgroup venv binary pfuzzer; do
    total=$((total + 1))
    if "check_$check"; then :; else failed=$((failed + 1)); fi
  done
  if ((failed == 0)); then printf 'All %d checks passed.\n' "$total";
  else printf '%d of %d checks failed.\n' "$failed" "$total"; fi
  ((failed == 0))
}
if (($# > 1)); then usage >&2; exit 2; fi
case ${1-} in
  --check) run_checks ;;
  -h|--help) usage ;;
  '') install_packages; install_uv; make_venv; install_pfuzzer; printf '==> Host checks\n'; run_checks ;;
  *) usage >&2; exit 2 ;;
esac
