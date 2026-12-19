#!/usr/bin/env bash
#
# MetaWAF installer (Unix: Linux / macOS / *BSD)
#
# Deploys the MetaWAF Metasploit module and its WAF fingerprint database into a
# Metasploit Framework or Metasploit Pro installation so it is usable from
# msfconsole and the Pro web UI.
#
#   ./install.sh                 Install into the per-user tree (~/.msf4)
#   ./install.sh --system        Install into the detected framework tree
#   ./install.sh --msf-path DIR  Install into an explicit framework root
#   ./install.sh --uninstall     Remove a previous MetaWAF install
#   ./install.sh --status        Show what is installed and where
#   ./install.sh --help          Full usage
#
# No Python, Ruby or other runtime is required to run this installer; it only
# copies files and (optionally) locates your Metasploit install.
#
set -euo pipefail

# --------------------------------------------------------------------------
# Constants / self-location
# --------------------------------------------------------------------------
PROG="$(basename "$0")"
# Resolve the directory containing this script, following symlinks.
_src="${BASH_SOURCE[0]}"
while [ -h "$_src" ]; do
  _dir="$(cd -P "$(dirname "$_src")" >/dev/null 2>&1 && pwd)"
  _src="$(readlink "$_src")"
  [[ "$_src" != /* ]] && _src="$_dir/$_src"
done
SCRIPT_DIR="$(cd -P "$(dirname "$_src")" >/dev/null 2>&1 && pwd)"

MODULE_REL="modules/auxiliary/scanner/http/metawaf.rb"
DATA_REL="data/metawaf/waf_fingerprints.json"
SRC_MODULE="$SCRIPT_DIR/$MODULE_REL"
SRC_DATA="$SCRIPT_DIR/$DATA_REL"
VERSION_FILE="$SCRIPT_DIR/VERSION"
VERSION="$( [ -f "$VERSION_FILE" ] && cat "$VERSION_FILE" || echo "unknown" )"

# Where the module/data land relative to a target root.
MOD_DEST_REL="modules/auxiliary/scanner/http/metawaf.rb"
# For a user install, data lives at <root>/data/metawaf/... (root = ~/.msf4).
# For a system install, data lives at <framework>/data/metawaf/... .
DATA_DEST_REL="data/metawaf/waf_fingerprints.json"

ACTION="install"
MODE="user"            # user | system | custom
CUSTOM_PATH=""
ASSUME_YES=0
VERBOSE=0

# --------------------------------------------------------------------------
# Output helpers
# --------------------------------------------------------------------------
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
  C_RST='\033[0m'; C_GRN='\033[0;32m'; C_YEL='\033[0;33m'; C_RED='\033[0;31m'; C_BLU='\033[0;36m'
else
  C_RST=''; C_GRN=''; C_YEL=''; C_RED=''; C_BLU=''
fi
info()  { printf '%b[*]%b %s\n' "$C_BLU" "$C_RST" "$*"; }
ok()    { printf '%b[+]%b %s\n' "$C_GRN" "$C_RST" "$*"; }
warn()  { printf '%b[!]%b %s\n' "$C_YEL" "$C_RST" "$*"; }
err()   { printf '%b[-]%b %s\n' "$C_RED" "$C_RST" "$*" >&2; }
vrb()   { if [ "$VERBOSE" -eq 1 ]; then printf '    %s\n' "$*"; fi; }

usage() {
  cat <<EOF
MetaWAF installer (Unix)  v${VERSION}

Usage: ./${PROG} [ACTION] [OPTIONS]

Actions (choose one; default: install):
  (none) / --install     Install the MetaWAF module and fingerprint DB
  --uninstall            Remove a previously installed MetaWAF
  --status               Show installation status and detected Metasploit
  --help                 Show this help

Target selection (for install/uninstall):
  --user                 Per-user install into \$HOME/.msf4 (default; no root)
  --system               Install into the detected Metasploit framework tree
                         (needed so Metasploit Pro's web UI sees the module;
                         usually requires sudo/root)
  --msf-path DIR         Install into an explicit framework root (the dir that
                         contains 'modules/' and 'data/'); implies a system-style
                         layout
  --pro                  Hint: prefer a detected Metasploit Pro tree for --system

Other:
  -y, --yes              Do not prompt for confirmation
  -v, --verbose          Verbose output
  --no-color             Disable colored output

Examples:
  ./${PROG}                          # user install, works for msfconsole
  sudo ./${PROG} --system            # system install for Framework + Pro
  sudo ./${PROG} --msf-path /opt/metasploit-framework/embedded/framework
  ./${PROG} --status
  sudo ./${PROG} --uninstall --system
EOF
}

# --------------------------------------------------------------------------
# Argument parsing
# --------------------------------------------------------------------------
while [ $# -gt 0 ]; do
  case "$1" in
    --install)   ACTION="install" ;;
    --uninstall) ACTION="uninstall" ;;
    --status)    ACTION="status" ;;
    --help|-h)   usage; exit 0 ;;
    --user)      MODE="user" ;;
    --system)    MODE="system" ;;
    --pro)       PREFER_PRO=1 ;;
    --msf-path)  shift; CUSTOM_PATH="${1:-}"; MODE="custom"
                 [ -z "$CUSTOM_PATH" ] && { err "--msf-path requires a directory"; exit 2; } ;;
    -y|--yes)    ASSUME_YES=1 ;;
    -v|--verbose) VERBOSE=1 ;;
    --no-color)  C_RST=''; C_GRN=''; C_YEL=''; C_RED=''; C_BLU='' ;;
    *)           err "Unknown argument: $1"; echo; usage; exit 2 ;;
  esac
  shift
done
PREFER_PRO="${PREFER_PRO:-0}"

# --------------------------------------------------------------------------
# Metasploit detection
# --------------------------------------------------------------------------

# Candidate framework roots (each should contain modules/ and data/).
framework_candidates() {
  local pro_first=()
  local std=()
  # Metasploit Pro / Rapid7 installer trees
  pro_first+=(
    "/opt/metasploit/apps/pro/metasploit-framework"
    "/opt/metasploit-pro/apps/pro/metasploit-framework"
    "/opt/metasploit/embedded/framework"
  )
  # Framework (omnibus, distro, macOS, brew) trees
  std+=(
    "/opt/metasploit-framework/embedded/framework"
    "/usr/share/metasploit-framework"
    "/opt/metasploit-framework"
    "/usr/local/share/metasploit-framework"
    "/opt/homebrew/opt/metasploit/libexec"
    "/usr/local/opt/metasploit/libexec"
    "$HOME/metasploit-framework/embedded/framework"
  )
  if [ "$PREFER_PRO" -eq 1 ]; then
    printf '%s\n' "${pro_first[@]}" "${std[@]}"
  else
    printf '%s\n' "${std[@]}" "${pro_first[@]}"
  fi
}

# Is DIR a usable framework root?
is_framework_root() {
  [ -d "$1/modules" ] && [ -d "$1/data" ]
}

# Try to derive the framework root from the msfconsole on PATH.
derive_from_binary() {
  local bin real d
  bin="$(command -v msfconsole 2>/dev/null || true)"
  [ -z "$bin" ] && return 1
  # resolve symlinks
  real="$bin"
  while [ -h "$real" ]; do
    d="$(cd -P "$(dirname "$real")" >/dev/null 2>&1 && pwd)"
    real="$(readlink "$real")"
    [[ "$real" != /* ]] && real="$d/$real"
  done
  d="$(cd -P "$(dirname "$real")" >/dev/null 2>&1 && pwd)"
  # walk up a few levels looking for a framework root
  local up="$d"
  for _ in 1 2 3 4 5 6; do
    if is_framework_root "$up"; then echo "$up"; return 0; fi
    # also check an embedded/framework under this level
    if is_framework_root "$up/embedded/framework"; then echo "$up/embedded/framework"; return 0; fi
    up="$(dirname "$up")"
    [ "$up" = "/" ] && break
  done
  return 1
}

# Echo the detected framework root, or empty.
detect_framework_root() {
  local c
  if d="$(derive_from_binary)"; then echo "$d"; return 0; fi
  while IFS= read -r c; do
    [ -z "$c" ] && continue
    if is_framework_root "$c"; then echo "$c"; return 0; fi
  done < <(framework_candidates)
  return 1
}

msf_version_string() {
  if command -v msfconsole >/dev/null 2>&1; then
    # --version is fast and does not start the console
    msfconsole --version 2>/dev/null | head -n1 || true
  fi
}

# --------------------------------------------------------------------------
# Resolve target directories based on MODE
# --------------------------------------------------------------------------
TARGET_ROOT=""        # the base dir the layout is applied under
MOD_DEST=""
DATA_DEST=""
LABEL=""

resolve_target() {
  case "$MODE" in
    user)
      TARGET_ROOT="${MSF4_HOME:-$HOME/.msf4}"
      MOD_DEST="$TARGET_ROOT/$MOD_DEST_REL"
      DATA_DEST="$TARGET_ROOT/$DATA_DEST_REL"
      LABEL="per-user ($TARGET_ROOT)"
      ;;
    system)
      local root
      if ! root="$(detect_framework_root)"; then
        err "Could not locate a Metasploit framework tree for --system."
        err "Specify it explicitly:  ./$PROG --system --msf-path /path/to/framework"
        err "(the path that contains 'modules/' and 'data/')"
        exit 3
      fi
      TARGET_ROOT="$root"
      MOD_DEST="$TARGET_ROOT/$MOD_DEST_REL"
      DATA_DEST="$TARGET_ROOT/$DATA_DEST_REL"
      LABEL="system framework ($TARGET_ROOT)"
      ;;
    custom)
      TARGET_ROOT="$CUSTOM_PATH"
      if ! is_framework_root "$TARGET_ROOT"; then
        warn "$TARGET_ROOT does not look like a framework root (missing modules/ or data/)."
        warn "Proceeding anyway; directories will be created as needed."
      fi
      MOD_DEST="$TARGET_ROOT/$MOD_DEST_REL"
      DATA_DEST="$TARGET_ROOT/$DATA_DEST_REL"
      LABEL="custom ($TARGET_ROOT)"
      ;;
  esac
}

confirm() {
  [ "$ASSUME_YES" -eq 1 ] && return 0
  local reply
  printf '%b[?]%b %s [y/N] ' "$C_YEL" "$C_RST" "$1"
  read -r reply </dev/tty 2>/dev/null || reply=""
  case "$reply" in y|Y|yes|YES) return 0 ;; *) return 1 ;; esac
}

check_writable() {
  local dir="$1"
  # find the nearest existing ancestor and test writability
  while [ ! -d "$dir" ] && [ "$dir" != "/" ]; do dir="$(dirname "$dir")"; done
  [ -w "$dir" ]
}

# --------------------------------------------------------------------------
# Actions
# --------------------------------------------------------------------------
do_install() {
  [ -f "$SRC_MODULE" ] || { err "Source module not found: $SRC_MODULE"; exit 4; }
  [ -f "$SRC_DATA" ]   || { err "Source fingerprint DB not found: $SRC_DATA"; exit 4; }

  resolve_target
  info "MetaWAF v$VERSION - installing ($LABEL)"
  vrb "module: $SRC_MODULE -> $MOD_DEST"
  vrb "data:   $SRC_DATA   -> $DATA_DEST"

  if ! check_writable "$MOD_DEST" || ! check_writable "$DATA_DEST"; then
    err "Target is not writable by the current user: $TARGET_ROOT"
    if [ "$MODE" = "system" ] || [ "$MODE" = "custom" ]; then
      err "Re-run with sudo:  sudo ./$PROG $([ "$MODE" = system ] && echo --system) $([ -n "$CUSTOM_PATH" ] && echo --msf-path "$CUSTOM_PATH")"
    fi
    exit 5
  fi

  confirm "Install MetaWAF into $TARGET_ROOT?" || { warn "Aborted."; exit 0; }

  mkdir -p "$(dirname "$MOD_DEST")" "$(dirname "$DATA_DEST")"
  cp -f "$SRC_MODULE" "$MOD_DEST"
  cp -f "$SRC_DATA" "$DATA_DEST"
  chmod 0644 "$MOD_DEST" "$DATA_DEST" 2>/dev/null || true

  ok "Installed module:        $MOD_DEST"
  ok "Installed fingerprint DB: $DATA_DEST"
  echo
  ok "MetaWAF v$VERSION installed."
  info "Use it from msfconsole:"
  echo "      msfconsole -q"
  echo "      msf6 > reload_all           # or: loadpath / restart to pick up new modules"
  echo "      msf6 > use auxiliary/scanner/http/metawaf"
  echo "      msf6 > set RHOSTS target.example.com"
  echo "      msf6 > set ACTION Detect    # Detect (default) | Test | All"
  echo "      msf6 > run"
  if [ "$MODE" = "system" ]; then
    echo
    info "Metasploit Pro: restart the service so the web UI loads the module:"
    echo "      sudo systemctl restart metasploit    # or: /etc/init.d/metasploit restart"
  fi
}

do_uninstall() {
  resolve_target
  info "MetaWAF - uninstalling ($LABEL)"
  local removed=0
  if [ -f "$MOD_DEST" ]; then
    rm -f "$MOD_DEST" && ok "Removed $MOD_DEST" && removed=1
  else
    vrb "module not present: $MOD_DEST"
  fi
  if [ -f "$DATA_DEST" ]; then
    rm -f "$DATA_DEST" && ok "Removed $DATA_DEST" && removed=1
    # prune empty metawaf data dir
    rmdir "$(dirname "$DATA_DEST")" 2>/dev/null || true
  else
    vrb "data not present: $DATA_DEST"
  fi
  if [ "$removed" -eq 1 ]; then
    ok "MetaWAF removed from $TARGET_ROOT"
  else
    warn "Nothing to remove in $TARGET_ROOT"
  fi
}

do_status() {
  info "MetaWAF v$VERSION - status"
  echo
  echo "Source package:"
  echo "  dir:    $SCRIPT_DIR"
  echo "  module: $( [ -f "$SRC_MODULE" ] && echo present || echo MISSING )"
  echo "  data:   $( [ -f "$SRC_DATA" ] && echo "present ($(wc -c <"$SRC_DATA" | tr -d ' ') bytes)" || echo MISSING )"
  echo
  echo "Metasploit detection:"
  local mv root
  mv="$(msf_version_string)"
  if [ -n "$mv" ]; then echo "  msfconsole: $mv"; else echo "  msfconsole: not found on PATH"; fi
  if root="$(detect_framework_root)"; then
    echo "  framework root: $root"
  else
    echo "  framework root: not detected (use --msf-path for --system installs)"
  fi
  echo
  echo "Installed locations:"
  local u_mod="${MSF4_HOME:-$HOME/.msf4}/$MOD_DEST_REL"
  local u_dat="${MSF4_HOME:-$HOME/.msf4}/$DATA_DEST_REL"
  echo "  user module: $( [ -f "$u_mod" ] && echo "INSTALLED  $u_mod" || echo "absent     $u_mod" )"
  echo "  user data:   $( [ -f "$u_dat" ] && echo "INSTALLED  $u_dat" || echo "absent     $u_dat" )"
  if [ -n "${root:-}" ]; then
    echo "  system module: $( [ -f "$root/$MOD_DEST_REL" ] && echo "INSTALLED  $root/$MOD_DEST_REL" || echo "absent     $root/$MOD_DEST_REL" )"
    echo "  system data:   $( [ -f "$root/$DATA_DEST_REL" ] && echo "INSTALLED  $root/$DATA_DEST_REL" || echo "absent     $root/$DATA_DEST_REL" )"
  fi
}

case "$ACTION" in
  install)   do_install ;;
  uninstall) do_uninstall ;;
  status)    do_status ;;
  *)         err "Unknown action: $ACTION"; exit 2 ;;
esac
