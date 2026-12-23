#!/usr/bin/env bash
#
# upgrade-hashcat.sh - replace Ubuntu's packaged hashcat with the newest hashcat 8
# release archive already downloaded to this machine, for use with flamejob.
#
#   Targets:  Ubuntu 22.04 (hashcat 6.2.5), 24.04 (6.2.6), 26.04 (7.1.2), x86-64
#   Archives: hashcat-X.Y.Z .7z, .zip, .tar.xz, .txz or .tar.gz, holding the
#             ready-built release (a source-only archive is skipped)
#
#   sudo ./upgrade-hashcat.sh --dry-run     test and show the plan, hashcat untouched
#   sudo ./upgrade-hashcat.sh               do it, after one confirmation
#
# What it installs, and why there:
#   /usr/local/bin/hashcat          the program
#   /usr/local/lib/libhashcat.so.*  its library
#   /usr/local/share/hashcat/       modules, kernels, rules, docs
#   /usr/bin/hashcat                link to the program (flamejob's default path)
# The release is compiled to look in exactly these places. Run from any other
# folder, hashcat writes its kernel cache and sessions next to the program, which
# fails with "Permission denied" for service users such as flamejob-agent.
#
# If any step fails after the old version is removed, the old one is put back.

set -Eeuo pipefail
export LC_ALL=C
umask 022

readonly BIN=/usr/local/bin/hashcat
readonly LIB_DIR=/usr/local/lib
readonly SHARE=/usr/local/share/hashcat
readonly COMPAT=/usr/bin/hashcat
readonly AGENT_ENV=/etc/flamejob-agent/agent.env
readonly SERVER_TOML=/etc/flamejob/flamejob.toml
readonly CLEAN_PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

# SHA-256 of the official release files on github.com/hashcat/hashcat/releases.
declare -rA OFFICIAL_SHA256=(
  [8.0.0]=9fa86e1bfd5dd898d3c83aa38a67b08db1ba5d2f5252dffa2af44a8c62585f49
  [8.1.0]=876b8f03c980580a5293334476ddf9ebf5781c4f730c87373c1b4d44eeea97a0
)

MIN_VERSION=8.0.0
ARCHIVE='' SEARCH_DIRS=() ASSUME_YES=0 DRY_RUN=0 FORCE=0 ALLOW_REMOVALS=0

say()  { printf '%s\n' "$*"; }
step() { printf '\n==> %s\n' "$*"; }
ok()   { printf '  [ok] %s\n' "$*"; }
warn() { printf '  [warning] %s\n' "$*" >&2; }
die()  { printf '\nERROR: %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
Usage: sudo ./upgrade-hashcat.sh [options]

  -a, --archive FILE     use this archive instead of searching for the newest
  -d, --dir DIR          also search DIR (repeatable)
  -m, --min-version X    ignore archives older than X (default 8.0.0)
  -n, --dry-run          test the new version and show the plan; at most
                         installs an unpacker (7zip, unzip), never touches hashcat
  -y, --yes              do not ask for confirmation
      --allow-removals   go ahead even if apt would remove other packages too
      --force            go ahead despite a failed pre-check
  -h, --help             show this help

Searched by default: your home folder, /opt, /srv, /usr/local/src, the current
folder and the script's folder.
EOF
}

need_arg() { [[ $# -ge 2 && -n $2 ]] || die "$1 needs a value"; }
while (($#)); do
  case $1 in
    -a|--archive)     need_arg "$@"; ARCHIVE=$2; shift 2 ;;
    -d|--dir)         need_arg "$@"; SEARCH_DIRS+=("$2"); shift 2 ;;
    -m|--min-version) need_arg "$@"; MIN_VERSION=$2; shift 2 ;;
    -n|--dry-run)     DRY_RUN=1; shift ;;
    -y|--yes)         ASSUME_YES=1; shift ;;
    --allow-removals) ALLOW_REMOVALS=1; shift ;;
    --force)          FORCE=1; shift ;;
    -h|--help)        usage; exit 0 ;;
    *)                usage >&2; die "unknown option: $1" ;;
  esac
done

# A failed pre-check stops the script unless --force was given.
blocker() { if ((FORCE)); then warn "$1 (continuing: --force)"; else die "$1"; fi; }

ver_ge() { [[ $(printf '%s\n%s\n' "$1" "$2" | sort -V | head -n1) == "$2" ]]; }
ver_gt() { [[ $1 != "$2" ]] && ver_ge "$1" "$2"; }
# "v8.1.0", "v6.2.6-851-gabc" -> plain X.Y.Z
binary_version() { "$1" --version 2>/dev/null | grep -oEm1 '[0-9]+\.[0-9]+\.[0-9]+' || true; }
pkg_version()    { dpkg-query -W -f='${db:Status-Status} ${Version}' "$1" 2>/dev/null | sed -n 's/^installed //p' || true; }

# ---- cleanup and rollback -----------------------------------------------------

WORK='' BACKUP='' OLD_PKG_VER='' CHANGED=0 DONE=0 AGENT_STOPPED=0

rollback() {
  step "Something failed: putting the previous hashcat back"
  rm -rf "$SHARE"
  rm -f "$BIN" "$LIB_DIR"/libhashcat.so*
  if [[ -L $COMPAT ]]; then rm -f "$COMPAT"; fi
  if [[ -n $BACKUP && -d $BACKUP ]]; then
    if [[ -e $BACKUP/hashcat ]]; then mv "$BACKUP/hashcat" "$BIN"; fi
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

# ---- system checks ------------------------------------------------------------

[[ $EUID -eq 0 ]] || die "run this with sudo"
[[ $(uname -m) == x86_64 ]] || die "the hashcat release archives are x86-64 only"

# shellcheck disable=SC1091
OS=$(. /etc/os-release && printf '%s %s' "${ID:-}" "${VERSION_ID:-}")
case $OS in
  'ubuntu 22.04'|'ubuntu 24.04'|'ubuntu 26.04') ;;
  *) blocker "this script is for Ubuntu 22.04, 24.04 and 26.04, not '$OS'" ;;
esac

CALLER=${SUDO_USER:-root}
CALLER_HOME=$(getent passwd "$CALLER" | cut -d: -f6)

WORK=$(mktemp -d /var/tmp/hashcat-upgrade.XXXXXX)
chmod 755 "$WORK"
mkdir "$WORK/home" "$WORK/unpacked" "$WORK/test"

# ---- find the newest archive --------------------------------------------------

readonly NAME_RE='^hashcat-([0-9]+\.[0-9]+\.[0-9]+)([^0-9].*)?\.(7z|zip|tar\.xz|txz|xz|tar\.gz|tgz)$'

seven_zip() {
  local c
  for c in 7z 7zz 7za; do command -v "$c" && return 0; done
  return 1
}

ensure_tool() {   # COMMAND PACKAGE
  command -v "$1" >/dev/null && return 0
  say "  installing $2 (needed to open the archive)"
  { apt-get install -y -qq "$2" || { apt-get update -qq && apt-get install -y -qq "$2"; }; } \
    >/dev/null 2>&1 || die "could not install $2, which is needed to open the archive"
}

ensure_extractor() {
  case ${1,,} in
    *.7z)
      seven_zip >/dev/null && return 0
      # Ubuntu 22.04's own "7zip" package has no 7z command; 26.04 has no p7zip-full.
      if [[ $OS == 'ubuntu 22.04' ]]; then ensure_tool 7z p7zip-full; else ensure_tool 7z 7zip; fi ;;
    *.zip)         ensure_tool unzip unzip ;;
    *.xz|*.txz)    ensure_tool xz xz-utils ;;
  esac
}

list_archive() {
  case ${1,,} in
    *.7z)  "$(seven_zip)" l -slt -- "$1" | sed -n 's/^Path = //p' ;;
    *.zip) unzip -Z1 -- "$1" ;;
    *)     tar -tf "$1" ;;
  esac
}

extract_archive() {
  case ${1,,} in
    *.7z)  "$(seven_zip)" x -y -o"$2" -- "$1" >/dev/null ;;
    *.zip) unzip -q -- "$1" -d "$2" ;;
    *)     tar -xf "$1" -C "$2" --no-same-owner ;;
  esac
}

# Prints "version<TAB>format rank<TAB>mtime<TAB>path", newest first.
find_archives() {
  local dir file base rank
  local dirs=("${SEARCH_DIRS[@]}" "$CALLER_HOME" /opt /srv /usr/local/src "$PWD" "$(dirname -- "$(readlink -f -- "$0")")")
  for dir in "${dirs[@]}"; do
    [[ -d $dir && $dir != / ]] || continue
    find "$(readlink -f -- "$dir")" -maxdepth 6 -type f -iname 'hashcat-[0-9]*' -print0 2>/dev/null || true
  done | sort -zu | while IFS= read -r -d '' file; do
    base=$(basename -- "$file")
    [[ ${base,,} =~ $NAME_RE ]] || continue
    ver_ge "${BASH_REMATCH[1]}" "$MIN_VERSION" || continue
    rank=1; [[ ${BASH_REMATCH[3]} == 7z ]] && rank=2
    printf '%s\t%s\t%s\t%s\n' "${BASH_REMATCH[1]}" "$rank" "$(stat -c %Y -- "$file")" "$file"
  done | sort -t$'\t' -k1,1Vr -k2,2nr -k3,3nr
}

has_binary() { list_archive "$1" 2>/dev/null | grep -E '(^|/)hashcat\.bin$' >/dev/null; }

step "Looking for a downloaded hashcat archive ($MIN_VERSION or newer)"
if [[ -n $ARCHIVE ]]; then
  [[ -f $ARCHIVE ]] || die "no such file: $ARCHIVE"
  ARCHIVE=$(readlink -f -- "$ARCHIVE")
  ensure_extractor "$ARCHIVE"
  has_binary "$ARCHIVE" || die "$ARCHIVE is not a hashcat release archive (no hashcat.bin inside, or it is damaged)"
else
  while IFS=$'\t' read -r _ _ _ file; do
    ensure_extractor "$file"
    if has_binary "$file"; then ARCHIVE=$file; break; fi
    warn "skipped $file: source code only, or damaged (no hashcat.bin inside)"
  done < <(find_archives)
  [[ -n $ARCHIVE ]] || die "found no hashcat $MIN_VERSION or newer archive. Use --archive FILE or --dir DIR."
fi
SHA=$(sha256sum -- "$ARCHIVE" | cut -d' ' -f1)
ok "using $ARCHIVE"

# Only a file with an official name (or a browser's " (1)" copy of one) is compared.
base=$(basename -- "$ARCHIVE")
if [[ $base =~ ^hashcat-([0-9]+\.[0-9]+\.[0-9]+)(\ ?\([0-9]+\))?\.7z$ && -n ${OFFICIAL_SHA256[${BASH_REMATCH[1]}]:-} ]]; then
  if [[ $SHA == "${OFFICIAL_SHA256[${BASH_REMATCH[1]}]}" ]]; then ok "checksum matches the official release"
  else blocker "checksum does not match the official hashcat ${BASH_REMATCH[1]} release: the file is damaged or altered"; fi
else
  warn "no known official checksum for this file. Its SHA-256 is $SHA"
fi

# ---- unpack and test, before anything is changed ------------------------------

step "Unpacking and testing the new version"
extract_archive "$ARCHIVE" "$WORK/unpacked" || die "could not unpack $ARCHIVE"
NEW_BIN=$(find "$WORK/unpacked" -maxdepth 3 -type f -name hashcat.bin -print -quit)
[[ -n $NEW_BIN ]] || die "no hashcat.bin in the unpacked archive"
TREE=$(dirname -- "$NEW_BIN")
chown -R root:root "$TREE"
chmod -R u=rwX,go=rX "$TREE"
chmod 755 "$NEW_BIN"
for item in modules OpenCL hashcat.hcstat2; do
  [[ -e $TREE/$item ]] || die "the archive is incomplete: $item is missing"
done
[[ -n $(find "$TREE" -maxdepth 1 -name 'libhashcat.so*' -print -quit) ]] ||
  die "the archive is incomplete: libhashcat.so is missing"
NEW_VER=$(binary_version "$NEW_BIN")
[[ -n $NEW_VER ]] || die "the new hashcat does not run on this system: $("$NEW_BIN" --version 2>&1 | tail -n2)"
ver_ge "$NEW_VER" "$MIN_VERSION" || die "the archive holds hashcat $NEW_VER, older than $MIN_VERSION"
ok "hashcat $NEW_VER runs here"

# A real crack of one known MD5: proves a usable GPU/CPU runtime, not just a program that starts.
printf 'flamejob\n' >"$WORK/test/words.txt"
TEST_HASH=$(printf 'flamejob' | md5sum | cut -d' ' -f1)
printf '%s\n' "$TEST_HASH" >"$WORK/test/hash.txt"
CRACK_LOG=$WORK/crack.log
crack_test() {   # PROGRAM [RUN-AS-USER]
  local home=$WORK/home prefix=()
  if [[ -n ${2:-} ]]; then
    home=$(getent passwd "$2" | cut -d: -f6)
    prefix=(runuser -u "$2" --)
  fi
  (cd / && timeout 300 "${prefix[@]}" env -i HOME="$home" PATH="$CLEAN_PATH" "$1" -m 0 -a 0 \
    --potfile-disable --quiet --session="upgradetest$$" \
    "$WORK/test/hash.txt" "$WORK/test/words.txt") >"$CRACK_LOG" 2>&1 </dev/null || true
  grep -qx "$TEST_HASH:flamejob" "$CRACK_LOG"
}
has_cuda() { (cd / && HOME="$WORK/home" timeout 120 "$1" -I 2>/dev/null </dev/null) | grep '^CUDA API' >/dev/null; }

OLD_PKG_VER=$(pkg_version hashcat)
OLD_BIN='' OLD_VER=''
if OLD_BIN=$(PATH=$CLEAN_PATH command -v hashcat); then OLD_VER=$(binary_version "$OLD_BIN"); else OLD_BIN=''; fi

say "  test crack with the new version (the first run compiles a kernel, so allow a minute)"
CAN_CRACK=0
if crack_test "$NEW_BIN"; then
  CAN_CRACK=1; ok "cracked a known MD5"
else
  sed 's/^/    | /' "$CRACK_LOG" | grep -v '| $' | tail -n 8 >&2 || true
  if [[ -n $OLD_BIN ]] && crack_test "$OLD_BIN"; then
    blocker "hashcat $OLD_VER can crack on this machine but $NEW_VER cannot, so upgrading would break it. hashcat 8 needs NVIDIA driver 500+, or PoCL 5.0+ for CPU-only (22.04 has an older PoCL)"
  else
    warn "no usable GPU or CPU runtime here, for the old version either. Fine for a control-plane-only host, not for an agent"
  fi
fi

if command -v nvidia-smi >/dev/null && ! has_cuda "$NEW_BIN"; then
  if [[ -n $OLD_BIN ]] && has_cuda "$OLD_BIN"; then
    blocker "hashcat $OLD_VER uses CUDA here but $NEW_VER cannot. It needs a CUDA 12 driver and CUDA Toolkit 12+; without them it uses OpenCL, which is slower"
  else
    warn "NVIDIA GPU found but CUDA is not usable: hashcat will use OpenCL, which is slower. For full speed install CUDA Toolkit 12+"
  fi
fi

# ---- plan ---------------------------------------------------------------------

if [[ -n $OLD_VER ]] && ! ver_gt "$NEW_VER" "$OLD_VER"; then
  if [[ $NEW_VER == "$OLD_VER" ]]; then
    say; say "hashcat $OLD_VER is already installed at $OLD_BIN. Nothing to do."; exit 0
  fi
  blocker "the installed hashcat $OLD_VER is newer than the archive ($NEW_VER)"
fi

PURGE=()
for p in hashcat hashcat-data hashcat-nvidia; do
  if [[ -n $(pkg_version "$p") ]]; then PURGE+=("$p"); fi
done
EXTRA=()
if ((${#PURGE[@]})); then
  SIM=$(apt-get -s purge "${PURGE[@]}") || die "apt cannot plan the removal. Fix apt first: sudo apt-get -f install"
  while read -r p; do
    case $p in hashcat|hashcat-data|hashcat-nvidia|'') ;; *) EXTRA+=("$p") ;; esac
  done < <(awk '/^(Purg|Remv) /{print $2}' <<<"$SIM")
elif [[ -e $COMPAT && ! -L $COMPAT ]]; then
  die "$COMPAT exists but belongs to no hashcat package. Move it away, then run this again"
fi

step "Plan"
say "  installed now : ${OLD_VER:-none}${OLD_BIN:+ at $OLD_BIN}"
say "  new version   : $NEW_VER, to $BIN"
say "  apt purge     : ${PURGE[*]:-nothing}"
if ((${#EXTRA[@]})); then
  say "  also removed  : ${EXTRA[*]}"
  if ((!ALLOW_REMOVALS)); then
    if ((DRY_RUN)); then warn "a real run would stop here: other packages depend on hashcat (see --allow-removals)"
    else die "apt would also remove: ${EXTRA[*]}. Use --allow-removals if that is fine"; fi
  fi
fi

agent_active() { [[ -d /run/systemd/system ]] && systemctl is-active --quiet flamejob-agent; }
hashcat_running() { pgrep -x 'hashcat|hashcat\.bin' >/dev/null; }

if agent_active; then say "  flamejob-agent: stopped during the change, then started again"; fi
if ((DRY_RUN)); then
  if hashcat_running; then warn "hashcat is running now: a real run would refuse until it finishes"; fi
  say; say "Dry run: hashcat was not changed."; exit 0
fi
if hashcat_running; then
  blocker "hashcat is running. Pause or finish the flamejob jobs on this host first: a chunk cut off here counts as a failure"
fi
if ((!ASSUME_YES)); then
  read -r -p $'\nGo ahead? [y/N] ' reply </dev/tty || die "no terminal to ask on. Use --yes"
  [[ $reply == [yY]* ]] || { say "Cancelled, nothing was changed."; exit 0; }
fi

# ---- remove the old version ---------------------------------------------------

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
  for p in "${PURGE[@]}"; do
    [[ -z $(pkg_version "$p") ]] || die "$p is still installed"
  done
  ok "purged ${PURGE[*]}"
fi

# An earlier copy under /usr/local is moved aside, not deleted.
if [[ -e $BIN || -L $BIN || -d $SHARE ]]; then
  BACKUP=/var/backups/hashcat-$(date +%Y%m%d-%H%M%S)
  mkdir -p "$BACKUP"
  if [[ -e $BIN || -L $BIN ]]; then mv "$BIN" "$BACKUP/hashcat"; fi
  if [[ -d $SHARE ]]; then mv "$SHARE" "$BACKUP/share"; fi
  find "$LIB_DIR" -maxdepth 1 -name 'libhashcat.so*' -exec mv -t "$BACKUP" {} +
  ok "moved the earlier /usr/local copy to $BACKUP"
fi

# ---- install the new version --------------------------------------------------

step "Installing hashcat $NEW_VER"
mkdir -p "$(dirname "$BIN")" "$LIB_DIR" "$SHARE"
find "$TREE" -maxdepth 1 -name 'libhashcat.so*' -exec install -m 755 -t "$LIB_DIR" {} +
install -m 755 "$NEW_BIN" "$BIN"
# Everything else, without the Windows files and what the test runs left behind.
find "$TREE" \( -name '*.dll' -o -name '*.exe' -o -name '*.cmd' \) -type f -delete
rm -rf "$TREE"/hashcat.bin "$TREE"/libhashcat.so* "$TREE"/{kernels,cache,sessions} \
       "$TREE"/hashcat.{log,dictstat2,potfile} "$TREE"/upgradetest*
cp -a "$TREE/." "$SHARE/"
ldconfig
# flamejob's agent and server configs name /usr/bin/hashcat.
ln -sfn "$BIN" "$COMPAT"
ok "installed"

# ---- verify -------------------------------------------------------------------

step "Verifying"
found=$(env -i PATH="$CLEAN_PATH" bash -c 'command -v hashcat') || die "hashcat is not on the PATH"
[[ $found == "$BIN" ]] || die "PATH finds $found, not $BIN"
ok "PATH finds $found"
[[ $(readlink -f "$COMPAT") == "$BIN" ]] || die "$COMPAT does not lead to $BIN"
for f in "$BIN" "$COMPAT"; do
  v=$(binary_version "$f")
  [[ $v == "$NEW_VER" ]] || die "$f reports version '${v:-none}', expected $NEW_VER"
  ok "$f is $v"
done

# Each account that runs hashcat must be able to use it, writing only to its own home.
TEST_USERS=()
for u in "$CALLER" flamejob-agent flamejob; do
  if [[ $u == root ]]; then continue; fi
  if getent passwd "$u" >/dev/null; then TEST_USERS+=("$u"); fi
done
for u in "" "${TEST_USERS[@]}"; do
  if ((CAN_CRACK)); then
    if crack_test "$BIN" "$u"; then ok "test crack works as ${u:-root}"; continue; fi
    sed 's/^/    | /' "$CRACK_LOG" | tail -n 8 >&2
    die "the test crack failed as ${u:-root}"
  fi
  home=$WORK/home prefix=()
  if [[ -n $u ]]; then home=$(getent passwd "$u" | cut -d: -f6); prefix=(runuser -u "$u" --); fi
  ks=$(cd / && "${prefix[@]}" env -i HOME="$home" PATH="$CLEAN_PATH" "$BIN" --keyspace -m 0 -a 3 '?d?d?d?d' 2>&1) || true
  [[ $(tail -n1 <<<"$ks") =~ ^[0-9]+$ ]] || die "hashcat does not work as ${u:-root}: $ks"
  ok "keyspace check works as ${u:-root} (cracking not tested: no runtime)"
done

check_config() {   # FILE CONFIGURED-PATH
  local p=$2 real
  if [[ $p != /* ]]; then p=$(PATH=$CLEAN_PATH command -v -- "$p" || printf '%s' "$p"); fi
  real=$(readlink -f -- "$p" 2>/dev/null || true)
  if [[ $real == "$BIN" ]]; then ok "$1 uses $2, which is the new version"
  else warn "$1 uses $2, which is NOT the new version. Set it to $BIN and restart the service"; fi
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
step "Done: hashcat ${OLD_VER:-(none)} -> $NEW_VER"
say "  Open shells may remember the old path: run 'hash -r' or open a new one."
if [[ -f $AGENT_ENV ]]; then
  say "  Upgrade every flamejob agent before resuming jobs, so all run the same version."
fi
