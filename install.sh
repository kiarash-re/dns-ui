#!/usr/bin/env bash
# DNS-UI installer and updater, pacman style. Run it as root and answer the questions, or pass
# --help for options and Managed Exit (--exit-node) enrollment notes.
#
#   bash <(curl -fsSL https://raw.githubusercontent.com/kiarash-re/dns-ui/main/install.sh)
#
# It installs the latest GitHub release. On a server that already has DNS-UI it updates it when
# a newer release exists, and keeps all its data. To install a build of your own instead (from
# build.sh), name it in DNS_UI_BIN: DNS_UI_BIN=./dist/dns-ui-linux-amd64 bash install.sh
set -euo pipefail
export LC_ALL=C

REPO=kiarash-re/dns-ui
BIN=${DNS_UI_INSTALL_BIN:-/usr/local/bin/dns-ui}
BIN_DIR=$(dirname "$BIN")
DIR=${DNS_UI_DIR:-/etc/dns-ui}
DB_DIR=${DNS_UI_DB_DIR:-/opt/dns-ui-db}
PG_DATA_DIR=${DNS_UI_PG_DATA_DIR:-/var/lib/postgresql/dns-ui}
SYSTEMD_UNIT=${DNS_UI_SYSTEMD_UNIT:-/etc/systemd/system/dns-ui.service}
SYSTEMD_RUN_DIR=${DNS_UI_SYSTEMD_RUN_DIR:-/run/systemd/system}
DB_ENV_FILE="$DIR/database.env"
DB_ENV_STAGED="$DIR/database.env.staging"
DB_ENV_BACKUP="$DIR/.database.env.pre-upgrade"
BIN_STAGED="${BIN}.new"
BIN_BACKUP="${BIN}.pre-upgrade"
UNIT_BACKUP="$DIR/.dns-ui.service.pre-upgrade"
INSTALL_STATE="$DIR/.install-state"
MIGRATED_MARKER="$DIR/.sqlite-migrated"
DB_MODE=''
DB_URL=''
DB_DIRECT_URL=''
DB_PGBOUNCER=''
DB_USER=''
DB_NAME=''
DB_PASSWORD=''

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
  BOLD=$'\e[1m' BLUE=$'\e[1;34m' RED=$'\e[1;31m' YELLOW=$'\e[1;33m' OFF=$'\e[0m'
else
  BOLD='' BLUE='' RED='' YELLOW='' OFF=''
fi
COLS=$(tput cols 2>/dev/null || echo 80)
[[ $COLS =~ ^[0-9]+$ ]] || COLS=80

msg() { printf '%s::%s %s%s%s\n' "$BLUE" "$OFF" "$BOLD" "$*" "$OFF"; }
warn() { printf '%swarning:%s %s\n' "$YELLOW" "$OFF" "$*" >&2; }
error() { printf '%serror:%s %s\n' "$RED" "$OFF" "$*" >&2; }
die() { error "$*"; exit 1; }
label() { printf '%s%-12s%s %s\n' "$BOLD" "$1" "$OFF" "$2"; }

usage() {
  cat <<EOF
Usage: bash install.sh [OPTIONS]

Install or update DNS-UI on a Linux (amd64/arm64) server with systemd.

Options:
  --exit-node   Prepare a host as a pure WatTunnel Managed Exit node (checks/installs
                wireguard-tools, iproute2, nftables, and ethtool, verifies kernel WireGuard
                support, and prints enrollment instructions without installing a panel or
                binding DNS/L4/L7/Xray ports).
  -h, --help    Show this help message and exit.

Managed Exit (--exit-node) enrollment without DNS/L4/L7/Xray:
  1. In the DNS-UI Panel, open Nodes -> Add node, enable WatTunnel Managed Exit (wt_exit),
     and leave DNS, Layer 7, Layer 4, and Xray disabled so ports 53/80/443 stay untouched.
  2. (Optional) Run 'bash install.sh --exit-node' as root on the Exit server to pre-install
     WireGuard/networking prerequisites (wireguard-tools, iproute2, nftables, ethtool).
  3. Run the 'node.sh --join <TOKEN>' command (or Docker DNS_UI_JOIN command) shown by the
     panel's Add node dialog to enroll the Managed Exit over mTLS.

Note on WatTunnel binaries:
  DNS-UI never installs or starts WatTunnel's standalone wattun-panel.service and never
  overwrites an existing /usr/local/bin/wattun. DNS-UI manages its own SHA-256-verified
  binary under <dataDir>/wattunnel/bin/wattun (default: $DIR/wattunnel/bin/wattun).

Environment variables:
  DNS_UI_BIN              Path to a local dns-ui binary to install instead of GitHub release
  DNS_UI_DIR              Data directory (default: /etc/dns-ui)
  DNS_UI_NONINTERACTIVE   Set to 1 for unattended installation
EOF
}

EXIT_NODE_PREP=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    -h | --help)
      usage
      exit 0
      ;;
    --exit-node)
      EXIT_NODE_PREP=1
      shift
      ;;
    *)
      die "unknown option: $1 (run with --help for usage)"
      ;;
  esac
done

# answers come from the terminal (fd 3), also when the script itself arrives on stdin
# (curl | bash)
if [ "${DNS_UI_NONINTERACTIVE:-}" != 1 ] && [ "$EXIT_NODE_PREP" != 1 ]; then
  if ! { : </dev/tty; } 2>/dev/null; then die "install.sh asks questions: run it in a terminal"; fi
  exec 3</dev/tty
fi

# ask PROMPT [secret]: reads one answer into REPLY; Ctrl-D cancels
ask() {
  printf '%s' "$1"
  if [ -n "${2:-}" ]; then
    IFS= read -rs -u 3 REPLY || { echo; die "cancelled"; }
    echo
  else
    read -r -u 3 REPLY || { echo; die "cancelled"; }
  fi
}

now() { printf '%s' "${EPOCHREALTIME:-$(date +%s.%N)}"; } # EPOCHREALTIME needs bash 5

# ask_yn PROMPT: a [Y/n] question
ask_yn() {
  ask "$BLUE::$OFF $BOLD$1 [Y/n]$OFF "
  case $REPLY in '' | [Yy] | [Yy][Ee][Ss]) return 0 ;; *) return 1 ;; esac
}

human() {
  awk -v b="$1" 'BEGIN { split("B KiB MiB GiB", u, " "); i = 1
    while (b >= 1024 && i < 4) { b /= 1024; i++ }
    printf (i == 1 ? "%d %s" : "%.1f %s"), b, u[i] }'
}

fsize() { if [ -f "$1" ]; then stat -c %s "$1" 2>/dev/null || stat -f %z "$1"; else echo 0; fi; }

TMP=''
CURL_PID=''
ROLLBACK_NEEDED=0
ROLLBACK_DONE=0
ACTIVATION_STARTED=0
SERVICE_STOPPED=0
CREATED_BIN_STAGED=0
CREATED_DB_ENV_STAGED=0
FRESH_INSTALL=0
PRIOR_VERSION=''
PRIOR_HAD_BIN=0
PRIOR_HAD_DB_ENV=0
PRIOR_HAD_UNIT=0
WAS_ACTIVE=0
SIGNIN_SAVED=0
MIGRATION_DONE=0

rollback_install() {
  local rc=0
  [ "$ROLLBACK_DONE" = 1 ] && return 0
  ROLLBACK_DONE=1

  if [ "$ACTIVATION_STARTED" = 1 ]; then
    warn "Rolling back to the previous DNS-UI installation..."
    if [ "$PRIOR_HAD_BIN" = 1 ]; then
      if [ -f "$BIN_BACKUP" ]; then
        if ! mv -f "$BIN_BACKUP" "$BIN"; then
          error "failed to restore previous binary from $BIN_BACKUP"
          rc=1
        fi
      else
        error "cannot restore previous binary: backup $BIN_BACKUP is missing"
        rc=1
      fi
    elif [ "$FRESH_INSTALL" = 1 ]; then
      rm -f "$BIN" || rc=1
    fi

    if [ "$PRIOR_HAD_DB_ENV" = 1 ]; then
      if [ -f "$DB_ENV_BACKUP" ]; then
        if ! mv -f "$DB_ENV_BACKUP" "$DB_ENV_FILE"; then
          error "failed to restore previous database credentials from $DB_ENV_BACKUP"
          rc=1
        else
          chmod 600 "$DB_ENV_FILE" 2>/dev/null || true
        fi
      else
        error "cannot restore previous database credentials: backup $DB_ENV_BACKUP is missing"
        rc=1
      fi
    else
      if [ -f "$DB_ENV_FILE" ]; then
        rm -f "$DB_ENV_FILE" || rc=1
      fi
    fi

    if [ "$PRIOR_HAD_UNIT" = 1 ]; then
      if [ -f "$UNIT_BACKUP" ]; then
        if ! mv -f "$UNIT_BACKUP" "$SYSTEMD_UNIT"; then
          error "failed to restore previous systemd unit from $UNIT_BACKUP"
          rc=1
        fi
      else
        error "cannot restore previous systemd unit: backup $UNIT_BACKUP is missing"
        rc=1
      fi
    else
      if [ -f "$SYSTEMD_UNIT" ]; then
        rm -f "$SYSTEMD_UNIT" || rc=1
      fi
    fi

    systemctl daemon-reload >/dev/null 2>&1 || true
  fi

  rm -f "$BIN_STAGED" "$DB_ENV_STAGED" 2>/dev/null || true
  CREATED_BIN_STAGED=0
  CREATED_DB_ENV_STAGED=0

  if [ "$WAS_ACTIVE" = 1 ] && { [ "$SERVICE_STOPPED" = 1 ] || [ "$ACTIVATION_STARTED" = 1 ]; }; then
    warn "Restarting previous DNS-UI service..."
    if ! systemctl restart dns-ui >/dev/null 2>&1; then
      warn "failed to restart previous DNS-UI service automatically"
      rc=1
    else
      sleep 1
      if ! systemctl is-active --quiet dns-ui; then
        warn "previous DNS-UI service did not become active after rollback"
        rc=1
      fi
    fi
  fi

  if [ "$rc" = 0 ]; then
    rm -f "$INSTALL_STATE" "$BIN_BACKUP" "$DB_ENV_BACKUP" "$UNIT_BACKUP" 2>/dev/null || true
  else
    warn "rollback encountered errors; preserving recovery state in $INSTALL_STATE"
  fi
  return "$rc"
}

cleanup() {
  local exit_code=$?
  trap - EXIT INT TERM
  set +e
  if [ -n "$CURL_PID" ]; then kill "$CURL_PID" 2>/dev/null || true; fi
  if [ "$exit_code" != 0 ] && [ "$ROLLBACK_NEEDED" = 1 ] && [ "$ROLLBACK_DONE" != 1 ]; then
    rollback_install || true
  fi
  if [ "$CREATED_BIN_STAGED" = 1 ] && [ -f "$BIN_STAGED" ]; then
    rm -f "$BIN_STAGED" 2>/dev/null || true
  fi
  if [ "$CREATED_DB_ENV_STAGED" = 1 ] && [ -f "$DB_ENV_STAGED" ]; then
    rm -f "$DB_ENV_STAGED" 2>/dev/null || true
  fi
  if [ -n "$TMP" ]; then rm -rf "$TMP" 2>/dev/null || true; fi
  exit "$exit_code"
}
trap cleanup EXIT
trap 'echo; error "interrupted"; exit 130' INT TERM

# quiet WHAT COMMAND...: runs a command and shows its output only when it fails
quiet() {
  local what=$1
  shift
  if ! "$@" >"$TMP/log" 2>&1; then
    error "$what failed:"
    cat "$TMP/log" >&2
    exit 1
  fi
}

pkg_install() {
  if command -v apt-get >/dev/null 2>&1; then
    quiet "apt-get update" apt-get update -qq
    quiet "apt-get install" env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$@"
  elif command -v dnf >/dev/null 2>&1; then
    quiet "dnf install" dnf install -y -q "$@"
  elif command -v yum >/dev/null 2>&1; then
    quiet "yum install" yum install -y -q "$@"
  else
    die "install $* yourself, then run this again"
  fi
}

# Non-fatal package installer for optional WatTunnel / Managed Exit host prerequisites.
# Supports Debian/Ubuntu (apt-get), Alpine (apk), and RHEL/Fedora/Rocky/Alma (dnf/yum).
try_pkg_install() {
  if [ "$#" -eq 0 ]; then return 0; fi
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update -qq >/dev/null 2>&1 || true
    env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$@" >/dev/null 2>&1
  elif command -v apk >/dev/null 2>&1; then
    apk add --no-cache "$@" >/dev/null 2>&1
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q "$@" >/dev/null 2>&1
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q "$@" >/dev/null 2>&1
  else
    return 1
  fi
}

# Safe, non-destructive WatTunnel & Managed Exit host prerequisites check/install.
# Never installs wattun-panel.service or overwrites /usr/local/bin/wattun; DNS-UI manages
# its own SHA-256-verified wattun binary under <dataDir>/wattunnel/bin/wattun.
ensure_wattunnel_prereqs() {
  local ip_pkg=iproute2
  local missing_pkgs=()
  local missing_cmds=()
  local pkg cmd

  if ! command -v apt-get >/dev/null 2>&1 && ! command -v apk >/dev/null 2>&1 &&
    { command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; }; then
    ip_pkg=iproute
  fi

  command -v wg >/dev/null 2>&1 || missing_pkgs+=(wireguard-tools)
  command -v ip >/dev/null 2>&1 || missing_pkgs+=("$ip_pkg")
  command -v nft >/dev/null 2>&1 || missing_pkgs+=(nftables)
  command -v ethtool >/dev/null 2>&1 || missing_pkgs+=(ethtool)

  if [ "${#missing_pkgs[@]}" -gt 0 ]; then
    msg "Installing WatTunnel & Managed Exit prerequisites (${missing_pkgs[*]})..."
    if ! try_pkg_install "${missing_pkgs[@]}"; then
      for pkg in "${missing_pkgs[@]}"; do
        try_pkg_install "$pkg" || true
      done
    fi
  fi

  for cmd in wg ip nft ethtool; do
    command -v "$cmd" >/dev/null 2>&1 || missing_cmds+=("$cmd")
  done

  if [ "${#missing_cmds[@]}" -gt 0 ]; then
    warn "optional WatTunnel host tools unavailable (${missing_cmds[*]}): continuing without failing"
    warn "install wireguard-tools, iproute2, nftables, and ethtool to enable WireGuard-over-WatTunnel"
  else
    if [ "${#missing_pkgs[@]}" -gt 0 ] || [ "${EXIT_NODE_PREP:-0}" = 1 ]; then
      msg "WatTunnel & Managed Exit host prerequisites ready (wg, ip, nft, ethtool)"
    fi
  fi

  if [ "${EXIT_NODE_PREP:-0}" = 1 ]; then
    if [ -d /sys/module/wireguard ]; then
      msg "Kernel WireGuard module is loaded"
    elif command -v modprobe >/dev/null 2>&1 && modprobe -n wireguard >/dev/null 2>&1; then
      msg "Kernel WireGuard module is available"
    else
      warn "kernel WireGuard support was not detected (ensure Linux >= 5.6 or wireguard kernel module is installed)"
    fi
  fi
}

# remote_size URL: the size of a download in bytes (0 when unknown)
remote_size() {
  local n
  n=$(curl -fsSLI -m 15 "$1" 2>/dev/null | tr -d '\r' |
    awk 'tolower($1) == "content-length:" { n = $2 } END { print n + 0 }') || n=0
  echo "${n:-0}"
}

# progress NAME DONE TOTAL START [end]: one pacman style download line
progress() {
  awk -v name="$1" -v got="$2" -v total="$3" -v t0="$4" -v t1="$(now)" -v end="${5:-}" \
    -v cols="$COLS" '
    function human(b, i) { i = 1; while (b >= 1024 && i < 4) { b /= 1024; i++ }
      return sprintf("%.1f %s", b, u[i]) }
    BEGIN {
      split("B KiB MiB GiB", u, " ")
      el = t1 - t0; rate = el > 0.1 ? got / el : 0
      if (end) { pct = 100; secs = el }
      else {
        pct = total > 0 ? int(got * 100 / total) : 0
        secs = (rate > 0 && total > got) ? (total - got) / rate : 0
      }
      if (pct > 100) pct = 100
      if (cols < 60) {
        w = cols - 7; if (w < 4) w = 4
        printf " %-" w "s %3d%%", substr(name, 1, w), pct
        exit
      }
      namew = int(cols * 6 / 10) - 31; if (namew < 8) namew = 8
      info = sprintf(" %-" namew "s %10s %12s %02d:%02d", substr(name, 1, namew), human(got),
        human(rate) "/s", int(secs / 60), int(secs) % 60)
      barw = cols - 1 - length(info) - 8; if (barw < 5) barw = 5
      fill = int(barw * pct / 100); bar = ""
      for (i = 0; i < barw; i++) bar = bar (i < fill ? "#" : "-")
      printf "%s [%s] %3d%%", info, bar, pct
    }'
}

# download URL FILE NAME TOTAL: downloads with a progress line
download() {
  local url=$1 out=$2 name=$3 total=$4 start
  start=$(now)
  curl -fsSL -o "$out" "$url" &
  CURL_PID=$!
  if [ -t 1 ]; then
    while kill -0 "$CURL_PID" 2>/dev/null; do
      printf '\r'
      progress "$name" "$(fsize "$out")" "$total" "$start"
      sleep 0.2
    done
  fi
  if ! wait "$CURL_PID"; then
    CURL_PID=''
    if [ -t 1 ]; then echo; fi
    return 1
  fi
  CURL_PID=''
  if [ -t 1 ]; then printf '\r'; fi
  progress "$name" "$(fsize "$out")" "$total" "$start" end
  echo
}

# (no `tr </dev/urandom | head`: tr dies of SIGPIPE and pipefail stops the script)
rand() {
  local s
  s=$(head -c 4096 /dev/urandom | tr -dc 'a-km-zA-HJ-NP-Z2-9')
  printf '%s' "${s:0:$1}"
}
port_busy() { command -v ss >/dev/null 2>&1 && ss -ltnH "( sport = :$1 )" 2>/dev/null | grep -q .; }
free_port() {
  local p
  for _ in $(seq 1 50); do
    p=$(((RANDOM % 40000) + 10000))
    port_busy "$p" || { echo "$p"; return; }
  done
  echo 2053
}
redact_dsn() {
  sed -E 's#(postgres(ql)?://[^:@/]+):[^@]+@#\1:***@#g' <<<"$1"
}
is_pgbouncer_url() {
  [[ $1 =~ :6432(/|$|\?) ]]
}

has_configured_database_env() {
  local f=$1
  [ -f "$f" ] && grep -Eq '^[[:space:]]*(export[[:space:]]+)?(DNS_UI_DATABASE_URL|DATABASE_URL)=[^[:space:]#]+' "$f" 2>/dev/null
}

systemd_has_database_url() {
  local f
  for f in "$SYSTEMD_UNIT" "${SYSTEMD_UNIT}.d"/*.conf; do
    [ -f "$f" ] || continue
    if grep -Eq '^[[:space:]]*Environment=.*(DNS_UI_DATABASE_URL|DATABASE_URL)=[^[:space:]]+' "$f" 2>/dev/null; then
      return 0
    fi
  done
  return 1
}

read_db_env_file() {
  local f=$1 line k v url='' pgb=''
  [ -f "$f" ] || return 1
  while IFS= read -r line || [ -n "$line" ]; do
    case $line in '' | \#*) continue ;; esac
    [[ $line == *=* ]] || continue
    k=${line%%=*}
    v=${line#*=}
    k=${k#export }
    v=${v%\"}; v=${v#\"}; v=${v%\'}; v=${v#\'}
    case $k in
      DNS_UI_DATABASE_URL) url=$v ;;
      DATABASE_URL) [ -n "$url" ] || url=$v ;;
      DNS_UI_DB_PGBOUNCER) pgb=$v ;;
    esac
  done <"$f"
  [ -n "$url" ] || return 1
  DB_URL=$url
  DB_PGBOUNCER=${pgb:-$(is_pgbouncer_url "$DB_URL" && echo true || echo false)}
  return 0
}

STATE_PHASE='' STATE_ROLE='' STATE_FRESH_INSTALL=0 STATE_LEGACY_MIGRATION=0
STATE_MIGRATED=0 STATE_DB_MODE='' STATE_PRIOR_VERSION='' STATE_TARGET_VERSION=''
STATE_PRIOR_HAD_BIN=0 STATE_PRIOR_HAD_DB_ENV=0 STATE_PRIOR_HAD_UNIT=0
STATE_WAS_ACTIVE=0 STATE_SIGNIN_SAVED=0

read_install_state() {
  local f=$1 line k v
  STATE_PHASE='' STATE_ROLE='' STATE_FRESH_INSTALL=0 STATE_LEGACY_MIGRATION=0
  STATE_MIGRATED=0 STATE_DB_MODE='' STATE_PRIOR_VERSION='' STATE_TARGET_VERSION=''
  STATE_PRIOR_HAD_BIN=0 STATE_PRIOR_HAD_DB_ENV=0 STATE_PRIOR_HAD_UNIT=0
  STATE_WAS_ACTIVE=0 STATE_SIGNIN_SAVED=0
  [ -f "$f" ] || return 1
  while IFS= read -r line || [ -n "$line" ]; do
    [[ $line == *=* ]] || continue
    k=${line%%=*}
    v=${line#*=}
    case $k in
      PHASE) STATE_PHASE=$v ;;
      ROLE) STATE_ROLE=$v ;;
      FRESH_INSTALL) STATE_FRESH_INSTALL=$v ;;
      LEGACY_MIGRATION) STATE_LEGACY_MIGRATION=$v ;;
      MIGRATED) STATE_MIGRATED=$v ;;
      DB_MODE) STATE_DB_MODE=$v ;;
      PRIOR_VERSION) STATE_PRIOR_VERSION=$v ;;
      TARGET_VERSION) STATE_TARGET_VERSION=$v ;;
      PRIOR_HAD_BIN) STATE_PRIOR_HAD_BIN=$v ;;
      PRIOR_HAD_DB_ENV) STATE_PRIOR_HAD_DB_ENV=$v ;;
      PRIOR_HAD_UNIT) STATE_PRIOR_HAD_UNIT=$v ;;
      WAS_ACTIVE) STATE_WAS_ACTIVE=$v ;;
      SIGNIN_SAVED) STATE_SIGNIN_SAVED=$v ;;
    esac
  done <"$f"
  return 0
}

write_install_state() {
  local phase=$1 tmp_state
  mkdir -p "$DIR"
  chmod 700 "$DIR"
  tmp_state=$(mktemp "$DIR/.install-state.XXXXXX")
  (
    umask 077
    cat >"$tmp_state" <<EOF
PHASE=$phase
ROLE=${ROLE:-panel}
FRESH_INSTALL=${FRESH_INSTALL:-0}
LEGACY_MIGRATION=${LEGACY_SQLITE:-0}
MIGRATED=${MIGRATION_DONE:-0}
DB_MODE=${DB_MODE:-}
PRIOR_VERSION=${PRIOR_VERSION:-}
TARGET_VERSION=${VERSION:-}
PRIOR_HAD_BIN=${PRIOR_HAD_BIN:-0}
PRIOR_HAD_DB_ENV=${PRIOR_HAD_DB_ENV:-0}
PRIOR_HAD_UNIT=${PRIOR_HAD_UNIT:-0}
WAS_ACTIVE=${WAS_ACTIVE:-0}
SIGNIN_SAVED=${SIGNIN_SAVED:-0}
EOF
  )
  chmod 600 "$tmp_state"
  mv -f "$tmp_state" "$INSTALL_STATE"
}

write_migrated_marker() {
  local tmp_marker
  tmp_marker=$(mktemp "$DIR/.sqlite-migrated.XXXXXX")
  (
    umask 077
    cat >"$tmp_marker" <<EOF
VERSION=$VERSION
MIGRATED_AT=$(date -u +%Y-%m-%dT%H:%M:%SZ)
SOURCE_SQLITE=$DIR/dns-ui.db
EOF
  )
  chmod 600 "$tmp_marker"
  mv -f "$tmp_marker" "$MIGRATED_MARKER"
}

# --- checks --------------------------------------------------------------------------------

[ "$(id -u)" = 0 ] || die "run this as root"
if [ "$EXIT_NODE_PREP" = 1 ]; then
  msg "Preparing host prerequisites for a pure DNS-UI WatTunnel Managed Exit node..."
  ensure_wattunnel_prereqs
  echo
  msg "Managed Exit host preparation complete"
  echo "DNS-UI did not touch /usr/local/bin/wattun or install wattun-panel.service."
  echo "DNS-UI manages its own verified wattun binary under $DIR/wattunnel/bin/wattun."
  echo
  echo "Next steps to enroll this server as a pure Managed Exit (without DNS/L4/L7/Xray):"
  echo "  1. In the DNS-UI Panel, open Nodes -> Add node."
  echo "  2. Enable WatTunnel Managed Exit (wt_exit) and leave DNS, L7, L4, and Xray disabled."
  echo "  3. Run the panel-generated join command (node.sh --join <TOKEN> or Docker DNS_UI_JOIN) here."
  exit 0
fi
[ -d "$SYSTEMD_RUN_DIR" ] || die "DNS-UI needs systemd"
case "$(uname -m)" in
  x86_64 | amd64) ARCH=amd64 ;;
  aarch64 | arm64) ARCH=arm64 ;;
  *) die "unsupported CPU: $(uname -m) (DNS-UI runs on amd64 and arm64)" ;;
esac
# work files sit next to where the binary goes: /tmp may be mounted noexec
mkdir -p "$BIN_DIR"
TMP=$(mktemp -d "$BIN_DIR/.dns-ui-install.XXXXXX")
if ! command -v curl >/dev/null 2>&1; then
  msg "Installing curl..."
  pkg_install curl
fi

# an existing install is updated and keeps its data
OLD='' ROLE='' LEGACY_SQLITE='' PENDING_ACTIVATION=''
if [ -f "$INSTALL_STATE" ]; then
  read_install_state "$INSTALL_STATE"
  if [ "$STATE_LEGACY_MIGRATION" = 1 ] && [ -f "$MIGRATED_MARKER" ] &&
    [ -f "$DB_ENV_FILE" ] && [ -x "$BIN" ]; then
    rm -f "$INSTALL_STATE" "$BIN_BACKUP" "$DB_ENV_BACKUP" "$UNIT_BACKUP" "$BIN_STAGED" "$DB_ENV_STAGED" 2>/dev/null || true
    STATE_PHASE='' STATE_ROLE='' STATE_LEGACY_MIGRATION=0 STATE_MIGRATED=0
  else
    PENDING_ACTIVATION=1
    PRIOR_VERSION=$STATE_PRIOR_VERSION
    PRIOR_HAD_BIN=$STATE_PRIOR_HAD_BIN
    PRIOR_HAD_DB_ENV=$STATE_PRIOR_HAD_DB_ENV
    PRIOR_HAD_UNIT=$STATE_PRIOR_HAD_UNIT
    WAS_ACTIVE=$STATE_WAS_ACTIVE
    SIGNIN_SAVED=$STATE_SIGNIN_SAVED
    MIGRATION_DONE=$STATE_MIGRATED
    FRESH_INSTALL=$STATE_FRESH_INSTALL
    ACTIVATION_STARTED=1
    warn "detected an interrupted previous activation; resuming recovery"
  fi
fi

if [ -f "$DB_ENV_FILE" ] || [ -f "$DIR/pki/ca.crt" ] || [ -f "$DIR/dns-ui.db" ] ||
  [ -f "$DIR/node/node.json" ] || [ -f "$MIGRATED_MARKER" ] || [ -n "$PENDING_ACTIVATION" ]; then
  if [ -f "$DIR/node/node.json" ] || [ "$STATE_ROLE" = node ]; then
    ROLE=node
  else
    ROLE=panel
  fi
  if [ "$ROLE" = panel ] && [ -f "$DIR/dns-ui.db" ] && [ ! -f "$MIGRATED_MARKER" ]; then
    if [ -n "$PENDING_ACTIVATION" ] && [ "$STATE_LEGACY_MIGRATION" = 1 ]; then
      LEGACY_SQLITE=1
    elif [ ! -f "$DB_ENV_FILE" ] && ! systemd_has_database_url; then
      LEGACY_SQLITE=1
    fi
  fi
  if [ "$FRESH_INSTALL" != 1 ]; then
    OLD=$(DNS_UI_DIR="$DIR" "$BIN" version 2>/dev/null | awk '{ print $2 }') || true
    if [ -z "$OLD" ] && [ -n "$PRIOR_VERSION" ]; then
      OLD=$PRIOR_VERSION
    fi
    OLD=${OLD:-unknown}
  fi
else
  FRESH_INSTALL=1
fi

# --- questions -----------------------------------------------------------------------------

# newer A B: whether version A comes after B (v1.2.10 after v1.2.9, v1.2.3 after v1.2.3-beta1)
newer() {
  local a=${1#v} b=${2#v} ab bb
  [ "$a" != "$b" ] || return 1
  ab=${a%%-*} bb=${b%%-*}
  if [ "$ab" = "$bb" ]; then
    [[ $a == *-* ]] || return 0
    [[ $b == *-* ]] || return 1
    [ "$(printf '%s\n%s\n' "$a" "$b" | sort -V | tail -n 1)" = "$a" ]
    return
  fi
  [ "$(printf '%s\n%s\n' "$ab" "$bb" | sort -V | tail -n 1)" = "$ab" ]
}

# VERSION and SIZE of the latest release, or FILE and VERSION of the binary in DNS_UI_BIN
# (copied to $TMP/dns-ui)
VERSION='' SIZE=0 FILE=''
find_release() {
  local a=${DNS_UI_BIN:-} hdrs
  if [ -n "$a" ]; then
    [ -f "$a" ] || die "DNS_UI_BIN: no such file: $a"
    # the ELF machine field, since qemu can make a binary for another CPU run here
    case $(od -An -tx1 -j18 -N2 "$a" 2>/dev/null | tr -d ' \n') in
      3e00) [ "$ARCH" = amd64 ] || die "$a is for amd64, this server is $ARCH" ;;
      b700) [ "$ARCH" = arm64 ] || die "$a is for arm64, this server is $ARCH" ;;
      *) die "$a is not a DNS-UI binary for this server ($ARCH)" ;;
    esac
    cp "$a" "$TMP/dns-ui" && chmod 755 "$TMP/dns-ui"
    VERSION=$(DNS_UI_DIR="$DIR" "$TMP/dns-ui" version 2>/dev/null | awk '{ print $2 }') || VERSION=''
    [ -n "$VERSION" ] || die "$a is not a DNS-UI binary for this server ($ARCH)"
    FILE=$(realpath "$a")
    return
  fi
  msg "Checking the latest release..."
  hdrs=$(curl -fsI -m 15 "https://github.com/$REPO/releases/latest" 2>/dev/null) ||
    die "cannot reach github.com to find the latest release"
  VERSION=$(tr -d '\r' <<<"$hdrs" | sed -n 's#^[Ll]ocation: .*/tag/##p')
  [ -n "$VERSION" ] || die "github.com/$REPO has no release yet"
  [[ $VERSION =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || die "unexpected release name: $VERSION"
  SIZE=$(remote_size "https://github.com/$REPO/releases/download/$VERSION/dns-ui-linux-$ARCH")
  [ "$SIZE" != 0 ] || die "release $VERSION has no dns-ui-linux-$ARCH"
}

# the address this server uses to reach the internet, like the panel finds it (no lookup service)
server_ip() {
  ip -4 route get 1.1.1.1 2>/dev/null | awk '{ for (i = 1; i < NF; i++) if ($i == "src") { print $(i + 1); exit } }'
}
private_ip() { [[ $1 =~ ^(10\.|127\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.|169\.254\.) ]]; }
valid_ipv4() {
  local IFS=. o
  [[ $1 =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || return 1
  for o in $1; do ((10#$o <= 255)) || return 1; done
}
valid_domain() { [[ ${#1} -le 253 && $1 =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]]; }

# DB_MODE (docker or external), DB_URL and DB_PGBOUNCER for a new panel or legacy SQLite upgrade
ask_database() {
  if [ -n "${DNS_UI_DATABASE_URL:-}" ]; then
    [[ $DNS_UI_DATABASE_URL =~ ^postgres(ql)?://.+ ]] || die "invalid DNS_UI_DATABASE_URL"
    DB_MODE=external
    DB_URL=$DNS_UI_DATABASE_URL
    DB_PGBOUNCER=${DNS_UI_DB_PGBOUNCER:-$(is_pgbouncer_url "$DB_URL" && echo true || echo false)}
    return
  fi
  if [ "${DNS_UI_DB_MODE:-}" = docker ]; then
    DB_MODE=docker
    return
  fi
  if [ -n "$PENDING_ACTIVATION" ] && { [ -n "$LEGACY_SQLITE" ] || [ "$FRESH_INSTALL" = 1 ]; }; then
    if [ "$STATE_DB_MODE" = external ]; then
      if read_db_env_file "$DB_ENV_STAGED" || { [ "$PRIOR_HAD_DB_ENV" = 0 ] && read_db_env_file "$DB_ENV_FILE"; }; then
        DB_MODE=external
        return
      fi
    elif [ "$STATE_DB_MODE" = docker ]; then
      DB_MODE=docker
      return
    fi
  fi
  if [ "${DNS_UI_NONINTERACTIVE:-}" = 1 ]; then
    DB_MODE=docker
    return
  fi
  echo
  msg "Database (PostgreSQL 17 + TimescaleDB)"
  printf '   1) Auto-setup Docker stack (TimescaleDB PG17 + PgBouncer in %s)\n   2) Use an existing external PostgreSQL URL (DNS_UI_DATABASE_URL)\n\n' "$DB_DIR"
  while :; do
    ask "Enter a number (default=1): "
    case ${REPLY:-1} in
      1) DB_MODE=docker; return ;;
      2) DB_MODE=external; break ;;
      *) error "invalid value: $REPLY" ;;
    esac
  done
  echo
  while :; do
    ask "Enter the PostgreSQL URL (postgres://...): " secret
    DB_URL=$REPLY
    [[ $DB_URL =~ ^postgres(ql)?://.+ ]] && break
    error "invalid PostgreSQL URL (expected postgres://... or postgresql://...)"
  done
  DB_PGBOUNCER=${DNS_UI_DB_PGBOUNCER:-$(is_pgbouncer_url "$DB_URL" && echo true || echo false)}
}

# USER_NAME, PASS, PORT and WPATH for a new install
MODE=random USER_NAME='' PASS='' PORT='' WPATH=''
ask_signin() {
  local def
  def=$(free_port)
  if [ "${DNS_UI_NONINTERACTIVE:-}" = 1 ]; then
    if [ -n "${DNS_UI_USERNAME:-}" ] || [ -n "${DNS_UI_PASSWORD:-}" ] ||
      [ -n "${DNS_UI_PORT:-}" ] || [ -n "${DNS_UI_PATH:-}" ]; then
      MODE=manual
    else
      MODE=random
    fi
    USER_NAME=${DNS_UI_USERNAME:-$(rand 10)}
    PASS=${DNS_UI_PASSWORD:-$(rand 16)}
    PORT=${DNS_UI_PORT:-$def}
    WPATH=${DNS_UI_PATH:-/$(rand 12)/}
    [[ $WPATH == /* ]] || WPATH=/$WPATH
    [[ $WPATH == */ ]] || WPATH=$WPATH/
    [[ $USER_NAME =~ ^[^[:space:]]+$ ]] || die "DNS_UI_USERNAME cannot be empty or have spaces"
    if [ "$(printf '%s' "$PASS" | LC_ALL=C.UTF-8 wc -m 2>/dev/null || echo ${#PASS})" -lt 8 ]; then
      die "DNS_UI_PASSWORD is too short (8 characters or more)"
    fi
    if [ ${#PASS} -gt 72 ]; then die "DNS_UI_PASSWORD is too long (72 bytes at most)"; fi
    if ! [[ $PORT =~ ^[0-9]{1,5}$ ]] || ((10#$PORT < 1 || 10#$PORT > 65535)); then
      die "invalid DNS_UI_PORT: $PORT"
    fi
    PORT=$((10#$PORT))
    [[ $WPATH =~ ^/[A-Za-z0-9._~/-]*$ ]] || die "invalid DNS_UI_PATH: $WPATH"
    return
  fi
  echo
  msg "Sign-in and panel address"
  printf '   1) random username, password, port and path\n   2) enter them myself\n\n'
  while :; do
    ask "Enter a number (default=1): "
    case ${REPLY:-1} in
      1) MODE=random; break ;;
      2) MODE=manual; break ;;
      *) error "invalid value: $REPLY" ;;
    esac
  done
  if [ "$MODE" = random ]; then
    USER_NAME=$(rand 10) PASS=$(rand 16) PORT=$def WPATH=/$(rand 12)/
    return
  fi
  echo
  while :; do
    ask "Enter a username: "
    USER_NAME=$REPLY
    [[ $USER_NAME =~ ^[^[:space:]]+$ ]] && break
    error "the username cannot be empty or have spaces"
  done
  while :; do
    ask "Enter a password (8 characters or more): " secret
    PASS=$REPLY
    if [ "$(printf '%s' "$PASS" | LC_ALL=C.UTF-8 wc -m 2>/dev/null || echo ${#PASS})" -lt 8 ]; then
      error "the password is too short"
      continue
    fi
    if [ ${#PASS} -gt 72 ]; then error "the password is too long (72 bytes at most)"; continue; fi
    ask "Enter the password again: " secret
    [ "$REPLY" = "$PASS" ] && break
    error "the passwords do not match"
  done
  while :; do
    ask "Enter the panel port (default=$def): "
    PORT=${REPLY:-$def}
    if ! [[ $PORT =~ ^[0-9]{1,5}$ ]] || ((10#$PORT < 1 || 10#$PORT > 65535)); then
      error "invalid port: $PORT"
      continue
    fi
    PORT=$((10#$PORT))
    if port_busy "$PORT"; then error "port $PORT is in use"; continue; fi
    break
  done
  while :; do
    ask "Enter the panel path, like /secret/ (default=random): "
    WPATH=${REPLY:-/$(rand 12)/}
    [[ $WPATH == /* ]] || WPATH=/$WPATH
    [[ $WPATH == */ ]] || WPATH=$WPATH/
    [[ $WPATH =~ ^/[A-Za-z0-9._~/-]*$ ]] && break
    error "use letters, digits and . _ ~ - / only"
  done
}

# SSL_MODE none, domain or ip, with SSL_HOST and the optional SSL_EMAIL
SSL_MODE=none SSL_HOST='' SSL_EMAIL=''
ask_ssl() {
  local ip res
  ip=$(server_ip)
  if [ "${DNS_UI_NONINTERACTIVE:-}" = 1 ]; then
    SSL_MODE=${DNS_UI_SSL_MODE:-none}
    SSL_HOST=${DNS_UI_SSL_HOST:-}
    SSL_EMAIL=${DNS_UI_SSL_EMAIL:-}
    case $SSL_MODE in
      none) return ;;
      domain)
        SSL_HOST=$(tr '[:upper:]' '[:lower:]' <<<"$SSL_HOST" | tr -d '[:space:]')
        valid_domain "$SSL_HOST" || die "invalid DNS_UI_SSL_HOST: $SSL_HOST"
        return
        ;;
      ip)
        SSL_HOST=${SSL_HOST:-$ip}
        valid_ipv4 "$SSL_HOST" || die "invalid DNS_UI_SSL_HOST: $SSL_HOST"
        return
        ;;
      *) die "invalid DNS_UI_SSL_MODE: $SSL_MODE" ;;
    esac
  fi
  echo
  msg "HTTPS for the panel"
  printf '   1) none, plain HTTP\n   2) Let'"'"'s Encrypt for a domain\n   3) Let'"'"'s Encrypt for this server'"'"'s IP address%s\n\n' "${ip:+ ($ip)}"
  while :; do
    ask "Enter a number (default=1): "
    case ${REPLY:-1} in
      1) SSL_MODE=none; return ;;
      2) SSL_MODE=domain; break ;;
      3) SSL_MODE=ip; break ;;
      *) error "invalid value: $REPLY" ;;
    esac
  done
  echo
  if [ "$SSL_MODE" = domain ]; then
    while :; do
      ask "Enter the domain, like panel.example.com: "
      SSL_HOST=$(tr '[:upper:]' '[:lower:]' <<<"$REPLY" | tr -d '[:space:]')
      valid_domain "$SSL_HOST" && break
      error "invalid domain: $REPLY"
    done
    res=$(getent ahostsv4 "$SSL_HOST" 2>/dev/null | awk '{ print $1 }' | sort -u | tr '\n' ' ') || res=''
    if [ -z "$res" ]; then
      warn "$SSL_HOST does not resolve yet: point it to this server before Let's Encrypt checks it"
    elif [ -n "$ip" ] && ! private_ip "$ip" && [[ " $res" != *" $ip "* ]]; then
      warn "$SSL_HOST points to ${res% }, not to this server ($ip)"
    fi
  else
    while :; do
      ask "Enter the IP address${ip:+ (default=$ip)}: "
      SSL_HOST=${REPLY:-$ip}
      valid_ipv4 "$SSL_HOST" && break
      error "invalid IPv4 address: $SSL_HOST"
    done
    if private_ip "$SSL_HOST"; then warn "$SSL_HOST is a private address: Let's Encrypt cannot reach it"; fi
  fi
  while :; do
    ask "Enter an email for expiry notices (optional): "
    SSL_EMAIL=$(tr -d '[:space:]' <<<"$REPLY")
    [ -z "$SSL_EMAIL" ] || [[ $SSL_EMAIL =~ ^[^@]+@[^@]+\.[^@]+$ ]] && break
    error "invalid email: $REPLY"
  done
}

confirm() {
  echo
  printf '%sPackages (1)%s dns-ui-%s\n\n' "$BOLD" "$OFF" "$VERSION"
  if [ -n "$OLD" ]; then label "Installed:" "$OLD ($ROLE)"; fi
  if [ -n "$FILE" ]; then
    label "Source:" "$FILE"
  else
    label "Source:" "github.com/$REPO release $VERSION ($ARCH)"
    label "Download:" "$(human "$SIZE")"
  fi
  label "Install to:" "$BIN (data in $DIR)"
  if [ -n "$DB_MODE" ]; then
    if [ "$DB_MODE" = docker ]; then
      label "Database:" "Docker TimescaleDB PG17 + PgBouncer ($DB_DIR)"
    else
      label "Database:" "external ($(redact_dsn "$DB_URL"))"
    fi
  fi
  if [ -n "$PENDING_ACTIVATION" ]; then
    label "Recovery:" "resuming interrupted previous activation"
  fi
  if [ -n "$LEGACY_SQLITE" ]; then
    label "Migration:" "legacy SQLite ($DIR/dns-ui.db) -> PostgreSQL"
  fi
  if [ "$FRESH_INSTALL" = 1 ] && [ "$SIGNIN_SAVED" != 1 ]; then
    if [ "$MODE" = random ]; then
      label "Sign-in:" "random, shown when the install ends"
    else
      label "Sign-in:" "username $USER_NAME"
    fi
    label "Panel:" "port $PORT, path $WPATH"
    case $SSL_MODE in
      none) label "HTTPS:" "none" ;;
      *) label "HTTPS:" "Let's Encrypt for $SSL_HOST$([ "$SSL_MODE" = ip ] && echo ", short-lived")" ;;
    esac
  fi
  if [ -n "$FILE" ] && [ "$OLD" = "$VERSION" ] && [ -z "$LEGACY_SQLITE" ] && [ -z "$PENDING_ACTIVATION" ]; then
    echo
    warn "dns-ui $VERSION is installed already, reinstalling"
  fi
  if [ "$SSL_MODE" != none ]; then
    echo
    warn "Let's Encrypt checks this server on port 80: keep it open"
  fi
  if [ "${DNS_UI_NONINTERACTIVE:-}" = 1 ]; then
    return
  fi
  echo
  if [ -n "$OLD" ] && [ "$FRESH_INSTALL" != 1 ]; then
    ask_yn "Proceed with update?" || exit 0
  else
    ask_yn "Proceed with installation?" || exit 0
  fi
}

find_release
if [ -n "$OLD" ] && [ -z "$FILE" ] && [ "$OLD" != unknown ]; then
  if [ "$OLD" = "$VERSION" ]; then
    if [ -n "$LEGACY_SQLITE" ] || [ -n "$PENDING_ACTIVATION" ]; then
      msg "DNS-UI $OLD is installed ($ROLE), retrying pending migration/activation for $VERSION"
    else
      msg "DNS-UI $OLD is installed ($ROLE) and up to date"
      exit 0
    fi
  elif ! newer "$VERSION" "$OLD"; then
    msg "DNS-UI $OLD is installed ($ROLE), newer than the latest release ($VERSION)"
    exit 0
  else
    msg "DNS-UI $OLD is installed ($ROLE), $VERSION is available"
  fi
fi
if [ "$FRESH_INSTALL" = 1 ]; then
  if [ ! -f "$DB_ENV_FILE" ]; then
    ask_database
  fi
  if [ "$SIGNIN_SAVED" != 1 ]; then
    ask_signin
    ask_ssl
  fi
elif [ -n "$LEGACY_SQLITE" ]; then
  ask_database
fi
confirm

# --- database ------------------------------------------------------------------------------

ensure_docker() {
  if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
    msg "Installing Docker..."
    if command -v apt-get >/dev/null 2>&1; then
      quiet "apt-get update" apt-get update -qq
      if ! env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq docker.io docker-compose-v2 >"$TMP/log" 2>&1; then
        pkg_install docker.io docker-compose-plugin
      elif ! docker compose version >/dev/null 2>&1; then
        pkg_install docker-compose-plugin
      fi
    elif command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then
      pkg_install docker docker-compose-plugin
    else
      die "install docker and docker compose v2 yourself, then run this again"
    fi
  fi
  quiet "starting docker" systemctl enable --now docker
  docker compose version >/dev/null 2>&1 || die "docker compose v2 is required"
}

setup_docker_db() {
  local k v mem_kb mem_mb shared_buffers effective_cache_size maintenance_work_mem ready=''
  mkdir -p "$DB_DIR" "$PG_DATA_DIR"
  chmod 700 "$DB_DIR"
  if [ -f "$DB_DIR/.env" ]; then
    while IFS='=' read -r k v; do
      v=${v%\"}; v=${v#\"}; v=${v%\'}; v=${v#\'}
      case $k in
        DB_USER) DB_USER=$v ;;
        DB_NAME) DB_NAME=$v ;;
        DB_PASSWORD) DB_PASSWORD=$v ;;
      esac
    done <"$DB_DIR/.env"
  fi
  if [ -z "$DB_PASSWORD" ]; then
    DB_USER=${DB_USER:-dnsui}
    DB_NAME=${DB_NAME:-dnsui}
    DB_PASSWORD=$(rand 28)
    (
      umask 077
      cat >"$DB_DIR/.env" <<EOF
DB_USER=$DB_USER
DB_NAME=$DB_NAME
DB_PASSWORD=$DB_PASSWORD
EOF
    )
    chmod 600 "$DB_DIR/.env"
  else
    DB_USER=${DB_USER:-dnsui}
    DB_NAME=${DB_NAME:-dnsui}
  fi

  mem_kb=$(awk '/^MemTotal:/ { print $2; exit }' /proc/meminfo 2>/dev/null || echo 0)
  [[ $mem_kb =~ ^[0-9]+$ ]] || mem_kb=0
  mem_mb=$((mem_kb / 1024))
  if [ "$mem_mb" -ge 3500 ]; then
    shared_buffers=1GB
    effective_cache_size=3GB
    maintenance_work_mem=256MB
  elif [ "$mem_mb" -ge 1800 ]; then
    shared_buffers=512MB
    effective_cache_size=1536MB
    maintenance_work_mem=256MB
  else
    shared_buffers=256MB
    effective_cache_size=768MB
    maintenance_work_mem=128MB
  fi

  cat >"$DB_DIR/compose.yaml" <<EOF
services:
  timescaledb:
    image: timescale/timescaledb:latest-pg17
    container_name: dnsui-timescaledb
    restart: always
    shm_size: 1gb
    environment:
      POSTGRES_USER: \${DB_USER}
      POSTGRES_PASSWORD: \${DB_PASSWORD}
      POSTGRES_DB: \${DB_NAME}
    command:
      - postgres
      - -c
      - shared_buffers=$shared_buffers
      - -c
      - effective_cache_size=$effective_cache_size
      - -c
      - work_mem=16MB
      - -c
      - maintenance_work_mem=$maintenance_work_mem
      - -c
      - max_connections=300
      - -c
      - wal_buffers=16MB
      - -c
      - checkpoint_completion_target=0.9
      - -c
      - random_page_cost=1.1
      - -c
      - effective_io_concurrency=200
      - -c
      - timescaledb.max_background_workers=8
    ports:
      - "127.0.0.1:5432:5432"
    volumes:
      - $PG_DATA_DIR:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -q -U \${DB_USER} -d \${DB_NAME}"]
      interval: 5s
      timeout: 5s
      retries: 12
    networks:
      - pg_backend

  pgbouncer:
    image: edoburu/pgbouncer:latest
    container_name: dnsui-pgbouncer
    restart: always
    environment:
      DB_HOST: timescaledb
      DB_PORT: 5432
      DB_USER: \${DB_USER}
      DB_PASSWORD: \${DB_PASSWORD}
      DB_NAME: \${DB_NAME}
      LISTEN_PORT: 6432
      POOL_MODE: transaction
      MAX_CLIENT_CONN: 500
      DEFAULT_POOL_SIZE: 40
      RESERVE_POOL_SIZE: 15
      AUTH_TYPE: scram-sha-256
      SERVER_RESET_QUERY: "DISCARD ALL"
      IGNORE_STARTUP_PARAMETERS: extra_float_digits
      LOG_CONNECTIONS: 0
      LOG_DISCONNECTIONS: 0
      LOG_POOLER_ERRORS: 1
      VERBOSE: 0
    ports:
      - "127.0.0.1:6432:6432"
    depends_on:
      timescaledb:
        condition: service_healthy
    healthcheck:
      test: ["CMD-SHELL", "pgrep -f pgbouncer > /dev/null"]
      interval: 5s
      timeout: 5s
      retries: 12
    networks:
      - pg_backend

networks:
  pg_backend:
    driver: bridge
EOF

  quiet "starting TimescaleDB and PgBouncer" docker compose -f "$DB_DIR/compose.yaml" up -d
  for _ in $(seq 1 30); do
    if docker exec dnsui-timescaledb pg_isready -q -U "$DB_USER" -d "$DB_NAME" >/dev/null 2>&1 &&
      [ "$(docker inspect -f '{{.State.Running}}' dnsui-pgbouncer 2>/dev/null || true)" = true ]; then
      ready=1
      break
    fi
    sleep 2
  done
  if [ -z "$ready" ]; then
    error "TimescaleDB or PgBouncer did not become ready within 60s:"
    docker compose -f "$DB_DIR/compose.yaml" logs --tail 30 >&2 || true
    exit 1
  fi
  DB_URL="postgres://${DB_USER}:${DB_PASSWORD}@127.0.0.1:6432/${DB_NAME}?sslmode=disable"
  DB_DIRECT_URL="postgres://${DB_USER}:${DB_PASSWORD}@127.0.0.1:5432/${DB_NAME}?sslmode=disable"
  DB_PGBOUNCER=true
}

write_staged_database_env() {
  local tmp_env
  mkdir -p "$DIR"
  chmod 700 "$DIR"
  tmp_env=$(mktemp "$DIR/.database.env.staging.XXXXXX")
  (
    umask 077
    cat >"$tmp_env" <<EOF
DNS_UI_DATABASE_URL=$DB_URL
DNS_UI_DB_PGBOUNCER=${DB_PGBOUNCER:-false}
DNS_UI_DB_MAX_CONNS=25
DNS_UI_DB_MIN_CONNS=4
DNS_UI_DB_MAX_CONN_LIFETIME=30m
DNS_UI_DB_MAX_CONN_IDLE_TIME=5m
DNS_UI_DB_HEALTH_CHECK_PERIOD=30s
DNS_UI_DB_CONNECT_TIMEOUT=10s
EOF
  )
  chmod 600 "$tmp_env"
  mv -f "$tmp_env" "$DB_ENV_STAGED"
  CREATED_DB_ENV_STAGED=1
  has_configured_database_env "$DB_ENV_STAGED" || die "failed to stage database credentials"
}

stage_binary() {
  local tmp_bin
  tmp_bin=$(mktemp "$BIN_DIR/.dns-ui.new.XXXXXX")
  install -m 755 "$TMP/dns-ui" "$tmp_bin"
  mv -f "$tmp_bin" "$BIN_STAGED"
  CREATED_BIN_STAGED=1
}

snapshot_prior_installation() {
  [ -z "$PENDING_ACTIVATION" ] || return 0
  PRIOR_VERSION=$OLD
  if [ -f "$BIN" ]; then
    PRIOR_HAD_BIN=1
    cp -p "$BIN" "$BIN_BACKUP"
    chmod 755 "$BIN_BACKUP"
  else
    PRIOR_HAD_BIN=0
  fi
  if [ -f "$DB_ENV_FILE" ]; then
    PRIOR_HAD_DB_ENV=1
    cp -p "$DB_ENV_FILE" "$DB_ENV_BACKUP"
    chmod 600 "$DB_ENV_BACKUP"
  else
    PRIOR_HAD_DB_ENV=0
  fi
  if [ -f "$SYSTEMD_UNIT" ]; then
    PRIOR_HAD_UNIT=1
    cp -p "$SYSTEMD_UNIT" "$UNIT_BACKUP"
  else
    PRIOR_HAD_UNIT=0
  fi
}

write_systemd_unit() {
  local unit_dir tmp_unit
  unit_dir=$(dirname "$SYSTEMD_UNIT")
  mkdir -p "$unit_dir"
  tmp_unit=$(mktemp "$unit_dir/.dns-ui.service.XXXXXX")
  cat >"$tmp_unit" <<UNIT
[Unit]
Description=DNS-UI
After=network-online.target docker.service
Wants=network-online.target docker.service

[Service]
EnvironmentFile=-$DB_ENV_FILE
ExecStart=$BIN run
Restart=always
RestartSec=2
SuccessExitStatus=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
UNIT
  chmod 644 "$tmp_unit"
  mv -f "$tmp_unit" "$SYSTEMD_UNIT"
}

# --- install -------------------------------------------------------------------------------

if ! command -v nft >/dev/null 2>&1; then
  msg "Installing nftables (needed for Layer 4)..."
  pkg_install nftables
fi
ensure_wattunnel_prereqs

if [ -z "$FILE" ]; then
  base="https://github.com/$REPO/releases/download/$VERSION"
  msg "Retrieving DNS-UI $VERSION..."
  download "$base/dns-ui-linux-$ARCH" "$TMP/dns-ui" "dns-ui-linux-$ARCH" "$SIZE" ||
    die "failed to download dns-ui-linux-$ARCH"
  msg "Checking integrity..."
  if [ "$SIZE" != 0 ] && [ "$(fsize "$TMP/dns-ui")" != "$SIZE" ]; then
    die "dns-ui-linux-$ARCH: the download is incomplete"
  fi
  sums=$(curl -fsSL "$base/sha256sums.txt") || die "cannot download sha256sums.txt of release $VERSION"
  want=$(awk -v f="dns-ui-linux-$ARCH" '$2 == f || $2 == "*" f { print $1 }' <<<"$sums")
  got=$(sha256sum "$TMP/dns-ui" | cut -d' ' -f1)
  [ -n "$want" ] || die "sha256sums.txt has no line for dns-ui-linux-$ARCH"
  [ "$want" = "$got" ] || die "dns-ui-linux-$ARCH: checksum mismatch, the download is broken"
  chmod 755 "$TMP/dns-ui"
  DNS_UI_DIR="$DIR" "$TMP/dns-ui" version >/dev/null 2>&1 || die "the downloaded binary does not run on this server"
fi

n=2
[ -z "$DB_MODE" ] || n=$((n + 1))
[ -z "$LEGACY_SQLITE" ] || n=$((n + 1))
if [ "$FRESH_INSTALL" = 1 ] && [ "$SIGNIN_SAVED" != 1 ]; then n=$((n + 1)); fi
step=0
msg "Installing DNS-UI $VERSION..."

mkdir -p "$DIR"
chmod 700 "$DIR"
stage_binary

if [ -z "$PENDING_ACTIVATION" ]; then
  if systemctl is-active --quiet dns-ui 2>/dev/null; then
    WAS_ACTIVE=1
  else
    WAS_ACTIVE=0
  fi
fi

if [ -n "$DB_MODE" ]; then
  step=$((step + 1))
  echo "($step/$n) Configuring the PostgreSQL database..."
  if [ "$DB_MODE" = docker ]; then
    ensure_docker
    setup_docker_db
  fi
  write_staged_database_env
fi

if [ -n "$LEGACY_SQLITE" ]; then
  step=$((step + 1))
  echo "($step/$n) Migrating legacy SQLite data to PostgreSQL..."
  ROLLBACK_NEEDED=1
  systemctl stop dns-ui >/dev/null 2>&1 || true
  SERVICE_STOPPED=1
  bak="$DIR/dns-ui.db.pre-pg-$(date +%Y%m%d-%H%M%S).bak"
  if [ -e "$bak" ]; then
    bak="${bak%.bak}-$$.bak"
  fi
  cp -p "$DIR/dns-ui.db" "$bak"
  chmod 600 "$bak"
  if [ -f "$DIR/dns-ui.db-wal" ]; then
    cp -p "$DIR/dns-ui.db-wal" "${bak}-wal"
    chmod 600 "${bak}-wal"
  fi
  if [ -f "$DIR/dns-ui.db-shm" ]; then
    cp -p "$DIR/dns-ui.db-shm" "${bak}-shm"
    chmod 600 "${bak}-shm"
  fi
  if ! DNS_UI_DIR="$DIR" "$BIN_STAGED" migrate-db --sqlite "$DIR/dns-ui.db" \
    --dsn "${DB_DIRECT_URL:-$DB_URL}" --include-logs --logs-days 31 >"$TMP/log" 2>&1; then
    error "SQLite to PostgreSQL migration failed:"
    cat "$TMP/log" >&2
    error "your SQLite database and backup ($bak) are preserved"
    rollback_install || true
    exit 1
  fi
  MIGRATION_DONE=1
fi

step=$((step + 1))
echo "($step/$n) Installing the binary to $BIN..."
ROLLBACK_NEEDED=1
if [ "$SERVICE_STOPPED" != 1 ]; then
  systemctl stop dns-ui >/dev/null 2>&1 || true
  SERVICE_STOPPED=1
fi
snapshot_prior_installation
write_install_state activating
ACTIVATION_STARTED=1
mv -f "$BIN_STAGED" "$BIN"
CREATED_BIN_STAGED=0
chmod 755 "$BIN"
if [ -n "$DB_MODE" ]; then
  mv -f "$DB_ENV_STAGED" "$DB_ENV_FILE"
  CREATED_DB_ENV_STAGED=0
  chmod 600 "$DB_ENV_FILE"
fi

step=$((step + 1))
echo "($step/$n) Writing the systemd service..."
write_systemd_unit
systemctl daemon-reload
if [ "$FRESH_INSTALL" = 1 ] && [ "$SIGNIN_SAVED" != 1 ]; then
  step=$((step + 1))
  echo "($step/$n) Saving the sign-in and panel address..."
  # the password goes in the environment, which ps does not show to other users
  DNS_UI_DIR="$DIR" DNS_UI_PASSWORD=$PASS quiet "saving the sign-in" "$BIN" setting --username "$USER_NAME" \
    --port "$PORT" --path "$WPATH"
  if [ "$SSL_MODE" != none ]; then
    if DNS_UI_DIR="$DIR" "$BIN" setting -h 2>&1 | grep -q -- '-ssl'; then
      DNS_UI_DIR="$DIR" quiet "saving the HTTPS settings" "$BIN" setting --domain "$SSL_HOST" --ssl http \
        ${SSL_EMAIL:+--email "$SSL_EMAIL"}
    else
      warn "this version cannot set up HTTPS here: use Settings > SSL in the panel"
      SSL_MODE=none
    fi
  fi
  SIGNIN_SAVED=1
  write_install_state activating
fi

# signin shows what a new install needs; it is shown even when the first start fails, since
# running the installer again only updates
signin() {
  local uri
  uri=$(DNS_UI_DIR="$DIR" "$BIN" uri 2>/dev/null) || uri="http://<server IP>:$PORT$WPATH"
  echo
  label "Panel:" "$uri"
  label "Username:" "$USER_NAME"
  label "Password:" "$PASS"
  echo
  echo "Save these now: the password is not shown again. Run dns-ui for the menu."
}

msg "Starting DNS-UI..."
STARTED=$(date +%s)
start_ok=1
if ! systemctl enable dns-ui >/dev/null 2>&1; then
  start_ok=0
elif ! systemctl restart dns-ui; then
  start_ok=0
else
  sleep 2
  if ! systemctl is-active --quiet dns-ui; then
    start_ok=0
  elif ! DNS_UI_DIR="$DIR" "$BIN" version >/dev/null 2>&1; then
    start_ok=0
  fi
fi
if [ "$start_ok" != 1 ]; then
  error "DNS-UI did not start. Its last log lines:"
  journalctl -u dns-ui -n 15 --no-pager >&2 || true
  if command -v ss >/dev/null 2>&1 && ss -lunH 2>/dev/null | awk '{ print $4 }' | grep -Eq '(^|:)53$'; then
    warn "something else uses port 53: stop it so DNS-UI can answer DNS"
  fi
  if [ "$FRESH_INSTALL" = 1 ] && [ "$SIGNIN_SAVED" = 1 ]; then
    ROLLBACK_NEEDED=0
    rm -f "$INSTALL_STATE" "$BIN_BACKUP" "$DB_ENV_BACKUP" "$UNIT_BACKUP" 2>/dev/null || true
    if [ -n "$USER_NAME" ]; then
      echo
      msg "The sign-in was saved: use it once DNS-UI runs"
      signin
    fi
  else
    rollback_install || true
  fi
  exit 1
fi

if [ -n "$LEGACY_SQLITE" ]; then
  write_migrated_marker
fi
rm -f "$INSTALL_STATE" "$BIN_BACKUP" "$DB_ENV_BACKUP" "$UNIT_BACKUP" "$BIN_STAGED" "$DB_ENV_STAGED" 2>/dev/null || true
ROLLBACK_NEEDED=0

if [ "$FRESH_INSTALL" != 1 ]; then
  msg "DNS-UI is updated to $(DNS_UI_DIR="$DIR" "$BIN" version | awk '{ print $2 }')"
  exit 0
fi

# the panel asks Let's Encrypt a few seconds after it starts
if [ "$SSL_MODE" != none ]; then
  msg "Getting a certificate for $SSL_HOST from Let's Encrypt..."
  got='' why=''
  for _ in $(seq 1 60); do
    sleep 2
    if DNS_UI_DIR="$DIR" "$BIN" uri 2>/dev/null | grep -q '^https://'; then got=1; break; fi
    why=$(journalctl -u dns-ui --since "@$STARTED" -o cat 2>/dev/null | grep 'certificate renewal failed' |
      tail -n 1 | sed -n 's/.* err=//p' | sed 's/^"//; s/"$//') || why=''
    if [ -n "$why" ]; then break; fi
  done
  if [ -n "$got" ]; then
    echo " the panel now uses HTTPS"
  else
    warn "no certificate yet${why:+: $why}"
    warn "the panel works on HTTP for now: try again from Settings > SSL"
  fi
fi

msg "DNS-UI $VERSION is installed"
if [ -n "$USER_NAME" ]; then
  signin
  if [ "$SSL_MODE" = none ]; then echo "To use HTTPS later, open Settings > SSL."; fi
fi
