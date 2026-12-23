#!/usr/bin/env bash
#
# install-hashcat.sh - install the hashcat release flamejob needs (8.1.0) on an
# Ubuntu 22.04, 24.04 or 26.04 x86-64 machine, from an offline copy or a download.
#
#   sudo ./install-hashcat.sh               use a local copy if there is one, else download
#   sudo ./install-hashcat.sh --offline     never use the network
#   ./install-hashcat.sh --bundle DIR       on a connected machine: make an offline bundle
#   ./install-hashcat.sh --check            check the installed hashcat, change nothing
#
# An install is accepted only if all of this holds; otherwise the previous hashcat
# is put back and the script fails:
#   - the archive has the pinned SHA-256 and MD5, or (repacked as .zip or .tar.xz)
#     its files have the pinned combined SHA-256
#   - every installed file has the hash it had in the archive
#   - hashcat reports 8.1.0 and can run the attacks flamejob uses it for: PCFG (-a 4),
#     PRINCE (-a 10), mask hybrid (-a 12) and token mask (-a 13)
#   - it cracks a known hash on this machine, as root and as each flamejob account
#
# It installs to /usr/local (bin/hashcat, lib/libhashcat.so.*, share/hashcat) and
# links /usr/bin/hashcat, flamejob's default path. The release is compiled for that
# layout: run from any other folder it writes its cache next to the program, which
# fails for service accounts such as flamejob-agent.

set -Eeuo pipefail
export LC_ALL=C
umask 022

# ---- the pinned release --------------------------------------------------------
readonly HC_VERSION=8.1.0
readonly ARCHIVE_NAME=hashcat-$HC_VERSION.7z
readonly ARCHIVE_SHA256=876b8f03c980580a5293334476ddf9ebf5781c4f730c87373c1b4d44eeea97a0
readonly ARCHIVE_MD5=5209621bfb942ec6a4296d181e7156fa
# SHA-256 over the sorted `sha256sum` list of the release's Linux files (see tree_list).
readonly TREE_SHA256=3bdbe6d6d85b8adb24316bd3b3b73fd72e83e766a6bbae67da3813da59688724
readonly URLS=(
  "https://github.com/hashcat/hashcat/releases/download/v$HC_VERSION/$ARCHIVE_NAME"
  "https://hashcat.net/files/$ARCHIVE_NAME"
)

readonly BIN=/usr/local/bin/hashcat
readonly LIB_DIR=/usr/local/lib
readonly SHARE=/usr/local/share/hashcat
readonly MANIFEST=$SHARE/.flamejob-manifest.sha256
readonly COMPAT=/usr/bin/hashcat
readonly AGENT_ENV=/etc/flamejob-agent/agent.env
readonly SERVER_TOML=/etc/flamejob/flamejob.toml
readonly CLEAN_PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

ARCHIVE='' SEARCH_DIRS=() MODE=install BUNDLE_DIR=''
OFFLINE=0 ASSUME_YES=0 DRY_RUN=0 NEED_DEVICE=1 ALLOW_REMOVALS=0

say()  { printf '%s\n' "$*"; }
step() { printf '\n==> %s\n' "$*"; }
ok()   { printf '  [ok] %s\n' "$*"; }
warn() { printf '  [warning] %s\n' "$*" >&2; }
die()  { printf '\nREJECTED: %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<EOF
Usage: sudo ./install-hashcat.sh [options]        installs hashcat $HC_VERSION

  -a, --archive FILE    use this archive
  -d, --dir DIR         also look for an archive in DIR (repeatable)
      --offline         do not download; fail if there is no local copy
      --bundle DIR      download and verify the archive into DIR, with checksum
                        files and this script, to carry to an offline machine
      --check           check the hashcat already installed; change nothing
      --control-plane   accept a machine with no GPU or CPU runtime. Only for a
                        server that sends all work to agents
  -n, --dry-run         verify and test the archive, show the plan, then stop
  -y, --yes             do not ask for confirmation
      --allow-removals  go ahead even if apt would remove other packages too
  -h, --help            show this help
EOF
}

need_arg() { [[ $# -ge 2 && -n $2 ]] || die "$1 needs a value"; }
while (($#)); do
  case $1 in
    -a|--archive)     need_arg "$@"; ARCHIVE=$2; shift 2 ;;
    -d|--dir)         need_arg "$@"; SEARCH_DIRS+=("$2"); shift 2 ;;
    --offline)        OFFLINE=1; shift ;;
    --bundle)         need_arg "$@"; MODE=bundle; BUNDLE_DIR=$2; shift 2 ;;
    --check)          MODE=check; shift ;;
    --control-plane)  NEED_DEVICE=0; shift ;;
    -n|--dry-run)     DRY_RUN=1; shift ;;
    -y|--yes)         ASSUME_YES=1; shift ;;
    --allow-removals) ALLOW_REMOVALS=1; shift ;;
    -h|--help)        usage; exit 0 ;;
    *)                usage >&2; die "unknown option: $1" ;;
  esac
done

binary_version() { "$1" --version 2>/dev/null | grep -oEm1 '[0-9]+\.[0-9]+\.[0-9]+' || true; }
pkg_version()    { dpkg-query -W -f='${db:Status-Status} ${Version}' "$1" 2>/dev/null | sed -n 's/^installed //p' || true; }
sum256() { sha256sum -- "$1" | cut -d' ' -f1; }
sum5()   { md5sum -- "$1" | cut -d' ' -f1; }

# ---- cleanup and rollback ------------------------------------------------------

WORK='' BACKUP='' OLD_PKG_VER='' CHANGED=0 DONE=0 AGENT_STOPPED=0

rollback() {
  step "Putting the previous hashcat back"
  rm -rf "$SHARE"
  rm -f "$BIN" "$LIB_DIR"/libhashcat.so*
  if [[ -L $COMPAT ]]; then rm -f "$COMPAT"; fi
  if [[ -n $BACKUP && -d $BACKUP ]]; then
    if [[ -e $BACKUP/hashcat ]]; then mv "$BACKUP/hashcat" "$BIN"; ln -sfn "$BIN" "$COMPAT"; fi
    if [[ -d $BACKUP/share ]]; then mv "$BACKUP/share" "$SHARE"; fi
    find "$BACKUP" -maxdepth 1 -name 'libhashcat.so*' -exec mv -t "$LIB_DIR" {} +
  fi
  ldconfig
  if [[ -n $OLD_PKG_VER && -z $(pkg_version hashcat) ]]; then
    DEBIAN_FRONTEND=noninteractive apt-get install -y "hashcat=$OLD_PKG_VER" ||
      DEBIAN_FRONTEND=noninteractive apt-get install -y hashcat ||
      warn "could not reinstall the package. Run: sudo apt-get install hashcat"
  fi
}

# shellcheck disable=SC2317,SC2329  # called by the EXIT trap
on_exit() {
  local rc=$?
  trap - EXIT
  set +e
  if ((CHANGED && !DONE)); then rollback; fi
  if ((AGENT_STOPPED)); then
    if systemctl start flamejob-agent; then ok "flamejob-agent started again"
    else warn "flamejob-agent did not start. See: journalctl -u flamejob-agent"; rc=1; fi
  fi
  if [[ -n $WORK ]]; then rm -rf "$WORK"; fi
  exit "$rc"
}
trap on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

WORK=$(mktemp -d /var/tmp/hashcat-install.XXXXXX)
chmod 755 "$WORK"
mkdir "$WORK/home" "$WORK/unpacked" "$WORK/test"

# ---- checksums -----------------------------------------------------------------

check_archive_sums() {
  [[ $(sum256 "$1") == "$ARCHIVE_SHA256" ]] || return 1
  [[ $(sum5 "$1") == "$ARCHIVE_MD5" ]]
}

# "<sha256>  ./path" for each Linux file of an unpacked release, sorted by path.
tree_list() {
  (cd "$1" && find . -type f ! -name '*.dll' ! -name '*.exe' ! -name '*.cmd' -print0 |
    sort -z | xargs -0 sha256sum)
}

download() {   # TARGET
  local url
  command -v curl >/dev/null || command -v wget >/dev/null || die "downloading needs curl or wget"
  for url in "${URLS[@]}"; do
    say "  $url"
    if command -v curl >/dev/null; then
      curl -fL --proto '=https' --retry 2 --connect-timeout 20 -sS -o "$1" "$url" || continue
    else
      wget -q --https-only --timeout=20 -O "$1" "$url" || continue
    fi
    if check_archive_sums "$1"; then ok "downloaded, SHA-256 and MD5 match"; return 0; fi
    warn "that file does not match the pinned checksums; not using it"
  done
  rm -f "$1"
  return 1
}

if [[ $MODE == bundle ]]; then
  step "Making an offline bundle in $BUNDLE_DIR"
  mkdir -p "$BUNDLE_DIR"
  target=$BUNDLE_DIR/$ARCHIVE_NAME
  if [[ -n $ARCHIVE ]]; then
    check_archive_sums "$ARCHIVE" || die "$ARCHIVE does not match the pinned checksums"
    cp -- "$ARCHIVE" "$target"
  elif [[ ! -f $target ]] || ! check_archive_sums "$target"; then
    download "$target" || die "could not download hashcat $HC_VERSION"
  fi
  printf '%s  %s\n' "$ARCHIVE_SHA256" "$ARCHIVE_NAME" >"$BUNDLE_DIR/SHA256SUMS"
  printf '%s  %s\n' "$ARCHIVE_MD5" "$ARCHIVE_NAME" >"$BUNDLE_DIR/MD5SUMS"
  install -m 755 "$(readlink -f -- "$0")" "$BUNDLE_DIR/install-hashcat.sh"
  (cd "$BUNDLE_DIR" && sha256sum -c --quiet SHA256SUMS && md5sum -c --quiet MD5SUMS)
  ok "ready. On the offline machine, in that folder: sudo ./install-hashcat.sh --offline"
  say "  A .7z needs 7-Zip there: package p7zip-full on 22.04, 7zip on 24.04 and 26.04."
  exit 0
fi

# ---- tests ---------------------------------------------------------------------

printf 'flamejob\n' >"$WORK/test/words.txt"
TEST_HASH=$(printf 'flamejob' | md5sum | cut -d' ' -f1)
printf '%s\n' "$TEST_HASH" >"$WORK/test/hash.txt"
LOG=$WORK/hashcat.log

# Run hashcat as a service would: clean environment, HOME of the account, cwd /.
as_user() {   # USER|"" PROGRAM ARGS...
  local user=$1 home=$WORK/home prefix=()
  shift
  if [[ -n $user ]]; then
    home=$(getent passwd "$user" | cut -d: -f6)
    prefix=(runuser -u "$user" --)
  fi
  (cd / && timeout 300 "${prefix[@]}" env -i HOME="$home" PATH="$CLEAN_PATH" "$@") >"$LOG" 2>&1 </dev/null || true
}

show_log() { sed 's/^/    | /' "$LOG" | grep -vE '\| *$' | tail -n 8 >&2 || true; }

# Exercise each attack's plugin and data files. Prints the first that fails.
missing_attack() {   # USER|"" PROGRAM
  local user=$1 prog=$2 w=$WORK/test/words.txt name
  local -A probe=(
    [PCFG]="-a 4 mask=?d?d?d?d" [PRINCE]="-a 10 $w"
    [mask-hybrid]="-a 12 ?d?w $w" [token-mask]="-a 13 ?1?d -1 $w"
  )
  for name in PCFG PRINCE mask-hybrid token-mask; do
    # shellcheck disable=SC2086  # the probe is a word list; no glob can match under /
    (set -f; as_user "$user" "$prog" --keyspace --session="installtest$$" -m 0 ${probe[$name]})
    if ! grep -qE '^[1-9][0-9]*$' "$LOG"; then printf '%s (%s)' "$name" "${probe[$name]%% [?m/]*}"; return 0; fi
  done
}

crack_test() {   # USER|"" PROGRAM
  as_user "$1" "$2" -m 0 -a 0 --potfile-disable --quiet --session="installtest$$" \
    "$WORK/test/hash.txt" "$WORK/test/words.txt"
  grep -qx "$TEST_HASH:flamejob" "$LOG"
}

readonly NO_RUNTIME="hashcat $HC_VERSION found no GPU or CPU it can use here. Install the runtime first: NVIDIA driver 500+ with CUDA Toolkit 12+, or PoCL 5+ for a CPU (22.04's own PoCL is too old)"

# Everything that must hold for an installed hashcat, as root and each account.
check_install() {
  local v m u accounts=("")
  [[ -x $BIN ]] || { say "there is no hashcat at $BIN"; return 1; }
  v=$(binary_version "$BIN")
  [[ $v == "$HC_VERSION" ]] || { say "$BIN is hashcat ${v:-unknown}, not $HC_VERSION"; return 1; }
  [[ $(readlink -f "$COMPAT") == "$BIN" ]] || { say "$COMPAT does not lead to $BIN"; return 1; }
  v=$(env -i PATH="$CLEAN_PATH" bash -c 'command -v hashcat' || true)
  [[ $v == "$BIN" ]] || { say "the PATH finds '$v', not $BIN"; return 1; }
  [[ -f $MANIFEST && $(sum256 "$MANIFEST") == "$TREE_SHA256" ]] ||
    { say "the file list $MANIFEST is missing or altered"; return 1; }
  # The list uses the archive's paths; the program and library live elsewhere.
  (cd "$SHARE" && sed -e "s|  \./hashcat\.bin\$|  $BIN|" -e "s|  \./\(libhashcat\.so[^/]*\)\$|  $LIB_DIR/\1|" "$MANIFEST" |
    sha256sum -c --quiet --strict - 2>/dev/null | head -n 5) >"$WORK/files.log" || true
  [[ ! -s $WORK/files.log ]] || { say "files are missing or altered: $(paste -sd ' ' "$WORK/files.log")"; return 1; }
  if [[ $EUID -eq 0 ]]; then
    for u in "${SUDO_USER:-}" flamejob-agent flamejob; do
      if [[ -n $u && $u != root ]] && getent passwd "$u" >/dev/null; then accounts+=("$u"); fi
    done
  fi
  for u in "${accounts[@]}"; do
    m=$(missing_attack "$u" "$BIN")
    [[ -z $m ]] || { say "as ${u:-$(id -un)}, this hashcat can't run $m"; return 1; }
    if ! crack_test "$u" "$BIN"; then
      if ((NEED_DEVICE)); then say "as ${u:-$(id -un)}, the test crack failed. If the runtime is missing: $NO_RUNTIME"; return 1; fi
    fi
  done
}

if [[ $MODE == check ]]; then
  step "Checking the installed hashcat"
  if ! why=$(check_install); then show_log; die "$why"; fi
  ok "hashcat $HC_VERSION is complete and works"
  DONE=1; exit 0
fi

# ---- system checks -------------------------------------------------------------

[[ $EUID -eq 0 ]] || die "run this with sudo"
[[ $(uname -m) == x86_64 ]] || die "the hashcat release is x86-64 only"
# shellcheck disable=SC1091
OS=$(. /etc/os-release && printf '%s %s' "${ID:-}" "${VERSION_ID:-}")
case $OS in
  'ubuntu 22.04'|'ubuntu 24.04'|'ubuntu 26.04') ;;
  *) die "this script is for Ubuntu 22.04, 24.04 and 26.04, not '$OS'" ;;
esac
CALLER_HOME=$(getent passwd "${SUDO_USER:-root}" | cut -d: -f6)

if [[ $(binary_version "$BIN") == "$HC_VERSION" ]] && ((!DRY_RUN)); then
  step "hashcat $HC_VERSION is already installed: checking it"
  if why=$(check_install); then ok "complete and working. Nothing to do."; DONE=1; exit 0; fi
  warn "$why. Reinstalling."
fi

# ---- get the archive -----------------------------------------------------------

seven_zip() {
  local c
  for c in 7z 7zz 7za; do command -v "$c" && return 0; done
  return 1
}

ensure_tool() {   # COMMAND PACKAGE; sets WHY on failure
  command -v "$1" >/dev/null && return 0
  WHY="the package $2 is needed to open it and is not installed"
  ((!OFFLINE)) || return 1
  say "  installing $2 (needed to open the archive)"
  { apt-get install -y -qq "$2" || { apt-get update -qq && apt-get install -y -qq "$2"; }; } \
    >/dev/null 2>&1 || { WHY="could not install $2, which is needed to open it"; return 1; }
}

ensure_unpacker() {   # ARCHIVE
  case ${1,,} in
    *.7z)
      if seven_zip >/dev/null; then return 0; fi
      # 22.04's "7zip" package has no 7z command; 26.04 has no p7zip-full.
      if [[ $OS == 'ubuntu 22.04' ]]; then ensure_tool 7z p7zip-full; else ensure_tool 7z 7zip; fi ;;
    *.zip) ensure_tool unzip unzip ;;
    *)     ensure_tool xz xz-utils ;;
  esac
}

unpack() {   # ARCHIVE
  case ${1,,} in
    *.7z)  "$(seven_zip)" x -y -o"$WORK/unpacked" -- "$1" ;;
    *.zip) unzip -q -- "$1" -d "$WORK/unpacked" ;;
    *)     tar -xf "$1" -C "$WORK/unpacked" --no-same-owner ;;
  esac
}

# Local copies, the official .7z before repacked ones.
find_local() {
  local dir ext
  for ext in 7z zip tar.xz txz; do
    for dir in "${SEARCH_DIRS[@]}" "$PWD" "$(dirname -- "$(readlink -f -- "$0")")" "$CALLER_HOME" /opt /srv /usr/local/src; do
      [[ -d $dir && $dir != / ]] || continue
      find "$(readlink -f -- "$dir")" -maxdepth 5 -type f -iname "hashcat-$HC_VERSION*.$ext" 2>/dev/null || true
    done
  done | awk '!seen[$0]++'
}

# Unpack and verify one archive. Leaves the release in TREE.
TREE='' WHY=''
accept_archive() {   # FILE
  local bin
  find "$WORK/unpacked" -mindepth 1 -delete
  if [[ ${1,,} == *.7z ]] && ! check_archive_sums "$1"; then
    WHY="its SHA-256 or MD5 is not that of the official hashcat $HC_VERSION release"; return 1
  fi
  ensure_unpacker "$1" || return 1
  unpack "$1" >/dev/null 2>&1 || { WHY="it can't be unpacked"; return 1; }
  bin=$(find "$WORK/unpacked" -maxdepth 3 -type f -name hashcat.bin -print -quit)
  [[ -n $bin ]] || { WHY="it holds no hashcat.bin (source code only?)"; return 1; }
  TREE=$(dirname -- "$bin")
  tree_list "$TREE" >"$WORK/manifest"
  [[ $(sum256 "$WORK/manifest") == "$TREE_SHA256" ]] || { WHY="its files are not those of the official hashcat $HC_VERSION release"; return 1; }
}

step "Getting hashcat $HC_VERSION"
if [[ -n $ARCHIVE ]]; then
  [[ -f $ARCHIVE ]] || die "no such file: $ARCHIVE"
  ARCHIVE=$(readlink -f -- "$ARCHIVE")
  accept_archive "$ARCHIVE" || die "$ARCHIVE: $WHY"
else
  while IFS= read -r file; do
    if accept_archive "$file"; then ARCHIVE=$file; break; fi
    warn "skipped $file: $WHY"
  done < <(find_local)
  if [[ -z $ARCHIVE ]]; then
    ((!OFFLINE)) || die "no usable copy of hashcat $HC_VERSION on this machine. Make one elsewhere with --bundle"
    say "  no local copy, downloading"
    ARCHIVE=$WORK/$ARCHIVE_NAME
    download "$ARCHIVE" || die "could not download hashcat $HC_VERSION. For an offline machine use --bundle"
    accept_archive "$ARCHIVE" || die "the download: $WHY"
  fi
fi
ok "using $ARCHIVE"
ok "checksums match the official release"

step "Testing it before changing anything"
chown -R root:root "$TREE"
chmod -R u=rwX,go=rX "$TREE"
chmod 755 "$TREE/hashcat.bin"
NEW_BIN=$TREE/hashcat.bin
v=$(binary_version "$NEW_BIN")
[[ $v == "$HC_VERSION" ]] || die "the archive's hashcat does not run here, or reports '${v:-nothing}'"
m=$(missing_attack "" "$NEW_BIN")
[[ -z $m ]] || { show_log; die "this hashcat can't run $m"; }
ok "PCFG, PRINCE, mask hybrid and token mask are available"
say "  test crack (the first run compiles a kernel, so allow a minute)"
if crack_test "" "$NEW_BIN"; then ok "cracked a known hash"
elif ((NEED_DEVICE)); then show_log; die "$NO_RUNTIME"
else warn "no GPU or CPU runtime: fine for a control plane, but this machine can't run jobs"; fi

# CUDA is optional but much faster, so losing it is worth stopping for.
has_cuda() { as_user "" "$1" -I; grep -q '^CUDA API' "$LOG"; }
OLD_BIN=$(PATH=$CLEAN_PATH command -v hashcat || true)
OLD_VER=''
if [[ -n $OLD_BIN ]]; then OLD_VER=$(binary_version "$OLD_BIN"); fi
if command -v nvidia-smi >/dev/null && ((NEED_DEVICE)) && ! has_cuda "$NEW_BIN"; then
  warn "NVIDIA GPU found but CUDA is not usable: hashcat will use OpenCL, which is slower. For full speed install CUDA Toolkit 12+"
  if [[ -n $OLD_BIN ]] && has_cuda "$OLD_BIN"; then
    die "hashcat $OLD_VER uses CUDA here and $HC_VERSION can't. Install a CUDA 12 driver and CUDA Toolkit 12+ first"
  fi
fi

# ---- plan ----------------------------------------------------------------------

OLD_PKG_VER=$(pkg_version hashcat)
PURGE=()
for p in hashcat hashcat-data hashcat-nvidia; do
  if [[ -n $(pkg_version "$p") ]]; then PURGE+=("$p"); fi
done
EXTRA=()
if ((${#PURGE[@]})); then
  SIM=$(apt-get -s purge "${PURGE[@]}") || die "apt can't plan the removal. Fix apt first: sudo apt-get -f install"
  while read -r p; do
    case $p in hashcat|hashcat-data|hashcat-nvidia|'') ;; *) EXTRA+=("$p") ;; esac
  done < <(awk '/^(Purg|Remv) /{print $2}' <<<"$SIM")
elif [[ -e $COMPAT && ! -L $COMPAT ]]; then
  die "$COMPAT exists but belongs to no hashcat package. Move it away, then run this again"
fi

agent_active() { [[ -d /run/systemd/system ]] && systemctl is-active --quiet flamejob-agent; }
hashcat_running() { pgrep -x 'hashcat|hashcat\.bin' >/dev/null; }

step "Plan"
say "  installed now : ${OLD_VER:-none}${OLD_BIN:+ at $OLD_BIN}"
say "  install       : $HC_VERSION, to $BIN"
say "  apt purge     : ${PURGE[*]:-nothing}"
if ((${#EXTRA[@]})); then say "  also removed  : ${EXTRA[*]}"; fi
if agent_active; then say "  flamejob-agent: stopped during the change, then started again"; fi
if ((DRY_RUN)); then say; say "Dry run: hashcat was not changed."; exit 0; fi
if ((${#EXTRA[@]} && !ALLOW_REMOVALS)); then die "apt would also remove: ${EXTRA[*]}. Use --allow-removals if that is fine"; fi
if hashcat_running; then
  die "hashcat is running. Pause or finish the flamejob jobs on this machine first: a chunk cut off here counts as a failure"
fi
if ((!ASSUME_YES)); then
  read -r -p $'\nGo ahead? [y/N] ' reply </dev/tty || die "no terminal to ask on. Use --yes"
  [[ $reply == [yY]* ]] || { say "Cancelled, nothing was changed."; exit 0; }
fi

# ---- replace -------------------------------------------------------------------

if agent_active; then
  step "Stopping flamejob-agent"
  AGENT_STOPPED=1
  systemctl stop flamejob-agent
fi
CHANGED=1
if ((${#PURGE[@]})); then
  step "Removing the packaged hashcat"
  # Keep the OpenCL runtime: once hashcat is gone, a later "apt autoremove" would take it.
  for p in ocl-icd-libopencl1 pocl-opencl-icd intel-opencl-icd mesa-opencl-icd; do
    if [[ -n $(pkg_version "$p") ]]; then apt-mark manual "$p" >/dev/null; fi
  done
  DEBIAN_FRONTEND=noninteractive apt-get purge -y "${PURGE[@]}" >"$WORK/apt.log" 2>&1 ||
    { tail -n 15 "$WORK/apt.log" >&2; die "apt could not remove hashcat"; }
  ok "purged ${PURGE[*]}"
fi
if [[ -e $BIN || -L $BIN || -d $SHARE ]]; then
  BACKUP=/var/backups/hashcat-$(date +%Y%m%d-%H%M%S)
  mkdir -p "$BACKUP"
  if [[ -e $BIN || -L $BIN ]]; then mv "$BIN" "$BACKUP/hashcat"; fi
  if [[ -d $SHARE ]]; then mv "$SHARE" "$BACKUP/share"; fi
  find "$LIB_DIR" -maxdepth 1 -name 'libhashcat.so*' -exec mv -t "$BACKUP" {} +
  ok "moved the earlier /usr/local copy to $BACKUP"
fi

step "Installing hashcat $HC_VERSION"
mkdir -p "$(dirname "$BIN")" "$LIB_DIR" "$SHARE"
# Exactly the files on the verified list: no Windows files, nothing the tests left.
(cd "$TREE" && cut -c67- "$WORK/manifest" | grep -vE '^\./(hashcat\.bin|libhashcat\.so[^/]*)$' |
  tar -cf - --no-recursion -T - | tar -xf - -C "$SHARE" --no-same-owner)
install -m 644 "$WORK/manifest" "$MANIFEST"
find "$TREE" -maxdepth 1 -name 'libhashcat.so*' -exec install -m 755 -t "$LIB_DIR" {} +
install -m 755 "$NEW_BIN" "$BIN"
find "$SHARE" -type d -exec chmod 755 {} +
ldconfig
ln -sfn "$BIN" "$COMPAT"
ok "installed"

step "Verifying the install"
if ! why=$(check_install); then show_log; die "$why"; fi
ok "$(wc -l <"$MANIFEST") files match the official release"
ok "all four attacks and a test crack work, as root and as each flamejob account"

check_config() {   # FILE CONFIGURED-PATH
  local p=$2
  if [[ $p != /* ]]; then p=$(PATH=$CLEAN_PATH command -v -- "$p" || printf '%s' "$p"); fi
  if [[ $(readlink -f -- "$p" 2>/dev/null || true) == "$BIN" ]]; then ok "$1 uses $2, which is this hashcat"
  else warn "$1 uses $2, which is NOT this hashcat. Set it to $BIN and restart the service"; fi
}
if [[ -f $AGENT_ENV ]]; then
  p=$(sed -nE 's/^[[:space:]]*FJ_AGENT_HASHCAT=["'\'']?([^"'\'']*[^"'\''[:space:]]).*/\1/p' "$AGENT_ENV" | tail -n1)
  check_config "$AGENT_ENV" "${p:-$COMPAT}"
fi
if [[ -f $SERVER_TOML ]]; then
  p=$(sed -nE '/^\[hashcat\]/,/^\[[^h]/ s/^[[:space:]]*binary[[:space:]]*=[[:space:]]*["'\'']([^"'\'']+).*/\1/p' "$SERVER_TOML" | head -n1)
  check_config "$SERVER_TOML" "${p:-$COMPAT}"
fi

DONE=1
step "Done: hashcat ${OLD_VER:-(none)} -> $HC_VERSION"
