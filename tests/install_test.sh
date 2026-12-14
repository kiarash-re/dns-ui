#!/usr/bin/env bash
# Isolated mock regression tests for install.sh (P0 H11).
# Runs entirely in temporary directories with mocked system/network binaries;
# never touches host files, services, or the network.
set -euo pipefail
export LC_ALL=C

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
INSTALL_SH="$REPO_ROOT/install.sh"

PASS_COUNT=0
FAIL_COUNT=0
CURRENT_TMP=''

cleanup_suite() {
  if [ -n "$CURRENT_TMP" ] && [ -d "$CURRENT_TMP" ]; then
    rm -rf "$CURRENT_TMP"
  fi
}
trap cleanup_suite EXIT

fail() {
  printf 'FAIL: %s\n' "$*" >&2
  if [ -n "${LAST_OUT:-}" ] && [ -f "$LAST_OUT" ]; then
    printf '--- installer output ---\n' >&2
    cat "$LAST_OUT" >&2
    printf '------------------------\n' >&2
  fi
  return 1
}

assert_eq() {
  local want=$1 got=$2 label=${3:-value}
  if [ "$want" != "$got" ]; then
    fail "$label: expected '$want', got '$got'"
  fi
}

assert_file_exists() {
  [ -f "$1" ] || fail "expected file to exist: $1"
}

assert_file_missing() {
  [ ! -e "$1" ] || fail "expected path to not exist: $1"
}

assert_contains() {
  local needle=$1 file=$2 label=${3:-$2}
  grep -Fq -- "$needle" "$file" || fail "$label: expected to contain '$needle'"
}

assert_not_contains() {
  local needle=$1 file=$2 label=${3:-$2}
  if grep -Fq -- "$needle" "$file"; then
    fail "$label: did not expect to contain '$needle'"
  fi
}

file_mode() {
  stat -c '%a' "$1" 2>/dev/null || stat -f '%Lp' "$1"
}

assert_mode() {
  local want=$1 path=$2
  local got
  got=$(file_mode "$path")
  assert_eq "$want" "$got" "mode of $path"
}

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{ print $1 }'
  else
    shasum -a 256 "$1" | awk '{ print $1 }'
  fi
}

# Build a mock dns-ui binary script at $1 with version $2 and tag $3.
make_mock_binary() {
  local out=$1 ver=$2 tag=${3:-$2}
  cat >"$out" <<EOF
#!/usr/bin/env bash
set -euo pipefail
MOCK_VER='$ver'
MOCK_TAG='$tag'
STATE="\${MOCK_STATE:?}"

case "\${1:-}" in
  version)
    echo "dns-ui \$MOCK_VER"
    exit 0
    ;;
  uri)
    echo "http://192.0.2.10:2053/panel/"
    exit 0
    ;;
  setting)
    if [ "\${2:-}" = "-h" ]; then
      echo "usage: dns-ui setting -ssl"
      exit 0
    fi
    [ -f "\${DNS_UI_DIR:?}/database.env" ] || { echo "missing database.env" >&2; exit 1; }
    printf 'ver=%s tag=%s dir=%s has_pass=%s args=%s\n' \
      "\$MOCK_VER" "\$MOCK_TAG" "\$DNS_UI_DIR" "\${DNS_UI_PASSWORD:+1}" "\$*" >>"\$STATE/setting.log"
    exit 0
    ;;
  migrate-db)
    shift
    live_ver="missing"
    if [ -x "\${DNS_UI_INSTALL_BIN:-}" ]; then
      live_ver=\$("\$DNS_UI_INSTALL_BIN" version 2>/dev/null | awk '{ print \$2 }' || echo broken)
    fi
    live_env=0
    [ -f "\${DNS_UI_DIR:?}/database.env" ] && live_env=1
    staged_env=0
    staged_mode=""
    if [ -f "\$DNS_UI_DIR/database.env.staging" ]; then
      staged_env=1
      staged_mode=\$(stat -c '%a' "\$DNS_UI_DIR/database.env.staging" 2>/dev/null || stat -f '%Lp' "\$DNS_UI_DIR/database.env.staging")
    fi
    cat >"\$STATE/migrate-snapshot.env" <<SNAP
RUNNER=\$0
RUNNER_VER=\$MOCK_VER
RUNNER_TAG=\$MOCK_TAG
LIVE_BIN_VER=\$live_ver
LIVE_DB_ENV=\$live_env
STAGED_DB_ENV=\$staged_env
STAGED_DB_ENV_MODE=\$staged_mode
ARGS=\$*
SNAP
    printf 'runner=%s ver=%s tag=%s args=%s\n' "\$0" "\$MOCK_VER" "\$MOCK_TAG" "\$*" >>"\$STATE/migrate.log"
    if [ -f "\$STATE/fail_migrate" ]; then
      echo "mock migrate-db forced failure" >&2
      exit 1
    fi
    echo "TABLE            SOURCE         DEST     INSERTED"
    echo "admins                1            1            1"
    exit 0
    ;;
  *)
    echo "unexpected mock dns-ui command: \$*" >&2
    exit 2
    ;;
esac
EOF
  chmod 755 "$out"
}

setup_env() {
  CURRENT_TMP=$(mktemp -d "${TMPDIR:-/tmp}/dns-ui-install-test.XXXXXX")
  TEST_ROOT="$CURRENT_TMP"
  MOCK_BIN="$TEST_ROOT/mock-bin"
  MOCK_STATE="$TEST_ROOT/state"
  MOCK_RELEASES="$TEST_ROOT/releases"
  FS_BIN="$TEST_ROOT/usr/local/bin/dns-ui"
  FS_DIR="$TEST_ROOT/etc/dns-ui"
  FS_DB_DIR="$TEST_ROOT/opt/dns-ui-db"
  FS_PG_DATA="$TEST_ROOT/var/lib/postgresql/dns-ui"
  FS_UNIT="$TEST_ROOT/etc/systemd/system/dns-ui.service"
  FS_SYSTEMD_RUN="$TEST_ROOT/run/systemd/system"

  mkdir -p "$MOCK_BIN" "$MOCK_STATE" "$MOCK_RELEASES" \
    "$(dirname "$FS_BIN")" "$FS_DIR" "$(dirname "$FS_UNIT")" "$FS_SYSTEMD_RUN"

  # Mock id (root)
  cat >"$MOCK_BIN/id" <<'EOF'
#!/usr/bin/env bash
if [ "${1:-}" = "-u" ]; then echo 0; else /usr/bin/id "$@"; fi
EOF

  # Mock uname (x86_64)
  cat >"$MOCK_BIN/uname" <<'EOF'
#!/usr/bin/env bash
if [ "${1:-}" = "-m" ]; then echo x86_64; else /usr/bin/uname "$@"; fi
EOF

  # Mock sleep (fast tests)
  cat >"$MOCK_BIN/sleep" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF

  # Mock nft
  cat >"$MOCK_BIN/nft" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF

  # Mock ss
  cat >"$MOCK_BIN/ss" <<'EOF'
#!/usr/bin/env bash
exit 1
EOF

  # Mock ip
  cat >"$MOCK_BIN/ip" <<'EOF'
#!/usr/bin/env bash
echo "1.1.1.1 via 192.0.2.1 dev eth0 src 192.0.2.10 uid 0"
EOF

  # Mock sha256sum (portable across Linux/macOS)
  cat >"$MOCK_BIN/sha256sum" <<'EOF'
#!/usr/bin/env bash
if [ -x /usr/bin/sha256sum ]; then
  exec /usr/bin/sha256sum "$@"
else
  exec shasum -a 256 "$@"
fi
EOF

  # Mock od (reports ELF amd64 header 3e 00 for mock script fixtures in DNS_UI_BIN)
  cat >"$MOCK_BIN/od" <<'EOF'
#!/usr/bin/env bash
if [ "${1:-}" = "-An" ] && [ "${2:-}" = "-tx1" ] && [ "${3:-}" = "-j18" ] && [ "${4:-}" = "-N2" ]; then
  echo " 3e 00"
  exit 0
fi
exec /usr/bin/od "$@"
EOF

  # Mock curl (strictly offline; serves local fixtures only)
  cat >"$MOCK_BIN/curl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
STATE="${MOCK_STATE:?}"
RELEASES="${MOCK_RELEASES:?}"
printf 'curl %s\n' "$*" >>"$STATE/curl.log"

out=""
head_only=0
url=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out=$2; shift 2 ;;
    -m) shift 2 ;;
    -*I*) head_only=1; shift ;;
    -*) shift ;;
    *) url=$1; shift ;;
  esac
done

case "$url" in
  https://github.com/*/releases/latest)
    if [ -f "$STATE/fail_curl_latest" ]; then
      echo "mock curl: simulated network failure" >&2
      exit 7
    fi
    ver=$(cat "$STATE/latest_version")
    printf 'HTTP/2 302\r\nLocation: https://github.com/kiarash-re/dns-ui/releases/tag/%s\r\n\r\n' "$ver"
    ;;
  https://github.com/*/releases/download/*/dns-ui-linux-amd64)
    ver=$(sed -E 's#.*/download/([^/]+)/dns-ui-linux-amd64$#\1#' <<<"$url")
    src="$RELEASES/$ver/dns-ui-linux-amd64"
    [ -f "$src" ] || { echo "mock curl: missing release fixture $src" >&2; exit 22; }
    if [ "$head_only" = 1 ]; then
      sz=$(stat -c %s "$src" 2>/dev/null || stat -f %z "$src")
      printf 'HTTP/2 200\r\nContent-Length: %s\r\n\r\n' "$sz"
    else
      cp "$src" "$out"
    fi
    ;;
  https://github.com/*/releases/download/*/sha256sums.txt)
    ver=$(sed -E 's#.*/download/([^/]+)/sha256sums.txt$#\1#' <<<"$url")
    src="$RELEASES/$ver/sha256sums.txt"
    [ -f "$src" ] || { echo "mock curl: missing checksums fixture $src" >&2; exit 22; }
    cat "$src"
    ;;
  *)
    echo "mock curl: unexpected URL (network disabled): $url" >&2
    exit 99
    ;;
esac
EOF

  # Mock systemctl
  cat >"$MOCK_BIN/systemctl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
STATE="${MOCK_STATE:?}"
printf 'systemctl %s\n' "$*" >>"$STATE/systemctl.log"

case "$*" in
  "daemon-reload")
    exit 0
    ;;
  "enable --now docker")
    echo 1 >"$STATE/docker.enabled"
    exit 0
    ;;
  "enable dns-ui")
    echo 1 >"$STATE/service.enabled"
    exit 0
    ;;
  "stop dns-ui")
    rm -f "$STATE/service.active" "$STATE/service.running_ver"
    exit 0
    ;;
  "is-active --quiet dns-ui")
    [ -f "$STATE/service.active" ]
    exit $?
    ;;
  "restart dns-ui" | "start dns-ui")
    if [ -f "$STATE/fail_restart_cmd" ]; then
      rm -f "$STATE/fail_restart_cmd" "$STATE/service.active"
      echo "mock systemctl restart failed" >&2
      exit 1
    fi
    ver=""
    if [ -x "${DNS_UI_INSTALL_BIN:-}" ]; then
      ver=$("$DNS_UI_INSTALL_BIN" version 2>/dev/null | awk '{ print $2 }' || true)
    fi
    if [ -f "$STATE/fail_start_version" ] && [ "$(cat "$STATE/fail_start_version")" = "$ver" ]; then
      rm -f "$STATE/service.active" "$STATE/service.running_ver"
      echo "mock dns-ui $ver crashed on startup" >"$STATE/journal.log"
      exit 0
    fi
    echo 1 >"$STATE/service.active"
    printf '%s\n' "$ver" >"$STATE/service.running_ver"
    exit 0
    ;;
  *)
    echo "mock systemctl: unexpected args: $*" >&2
    exit 1
    ;;
esac
EOF

  # Mock journalctl
  cat >"$MOCK_BIN/journalctl" <<'EOF'
#!/usr/bin/env bash
if [ -f "${MOCK_STATE:-}/journal.log" ]; then
  cat "$MOCK_STATE/journal.log"
else
  echo "mock journalctl: no logs"
fi
EOF

  # Mock docker
  cat >"$MOCK_BIN/docker" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
STATE="${MOCK_STATE:?}"
printf 'docker %s\n' "$*" >>"$STATE/docker.log"

case "${1:-}" in
  compose)
    shift
    if [ "${1:-}" = "version" ]; then
      echo "Docker Compose version v2.29.0"
      exit 0
    fi
    if [ -f "$STATE/fail_docker_up" ]; then
      echo "mock docker compose up failed" >&2
      exit 1
    fi
    echo 1 >"$STATE/docker.up"
    exit 0
    ;;
  exec)
    [ -f "$STATE/docker.up" ] || exit 1
    exit 0
    ;;
  inspect)
    if [ -f "$STATE/docker.up" ]; then
      echo "true"
      exit 0
    fi
    echo "false"
    exit 0
    ;;
  *)
    exit 0
    ;;
esac
EOF

  chmod 755 "$MOCK_BIN"/*
}

publish_release() {
  local ver=$1 tag=${2:-$1}
  mkdir -p "$MOCK_RELEASES/$ver"
  make_mock_binary "$MOCK_RELEASES/$ver/dns-ui-linux-amd64" "$ver" "$tag"
  printf '%s  dns-ui-linux-amd64\n' "$(sha256_of "$MOCK_RELEASES/$ver/dns-ui-linux-amd64")" \
    >"$MOCK_RELEASES/$ver/sha256sums.txt"
  printf '%s\n' "$ver" >"$MOCK_STATE/latest_version"
}

run_installer() {
  local out_file="$MOCK_STATE/last_run.out"
  local rc=0
  env \
    PATH="$MOCK_BIN:/usr/bin:/bin:/usr/sbin:/sbin" \
    MOCK_STATE="$MOCK_STATE" \
    MOCK_RELEASES="$MOCK_RELEASES" \
    NO_COLOR=1 \
    DNS_UI_NONINTERACTIVE=1 \
    DNS_UI_INSTALL_BIN="$FS_BIN" \
    DNS_UI_DIR="$FS_DIR" \
    DNS_UI_DB_DIR="$FS_DB_DIR" \
    DNS_UI_PG_DATA_DIR="$FS_PG_DATA" \
    DNS_UI_SYSTEMD_UNIT="$FS_UNIT" \
    DNS_UI_SYSTEMD_RUN_DIR="$FS_SYSTEMD_RUN" \
    "$@" \
    bash "$INSTALL_SH" >"$out_file" 2>&1 || rc=$?
  LAST_OUT="$out_file"
  LAST_RC="$rc"
  return 0
}

seed_legacy_sqlite_panel() {
  local ver=${1:-v1.0.0} tag=${2:-prior} active=${3:-1}
  make_mock_binary "$FS_BIN" "$ver" "$tag"
  mkdir -p "$FS_DIR/pki"
  printf 'LEGACY-SQLITE-DATA' >"$FS_DIR/dns-ui.db"
  printf 'LEGACY-WAL-DATA' >"$FS_DIR/dns-ui.db-wal"
  printf 'LEGACY-SHM-DATA' >"$FS_DIR/dns-ui.db-shm"
  printf 'ORIGINAL-CA-CERT' >"$FS_DIR/pki/ca.crt"
  printf 'ORIGINAL-CA-KEY' >"$FS_DIR/pki/ca.key"
  cat >"$FS_UNIT" <<EOF
[Unit]
Description=DNS-UI Legacy

[Service]
ExecStart=$FS_BIN run
EOF
  if [ "$active" = 1 ]; then
    echo 1 >"$MOCK_STATE/service.active"
    printf '%s\n' "$ver" >"$MOCK_STATE/service.running_ver"
  else
    rm -f "$MOCK_STATE/service.active" "$MOCK_STATE/service.running_ver"
  fi
}

# --- Test Cases -----------------------------------------------------------------------------

test_failed_migration_preserves_state_and_retries_same_version() {
  setup_env
  # Prior install is already v2.0.0 (SQLite) and target release is ALSO v2.0.0.
  seed_legacy_sqlite_panel "v2.0.0" "prior-sqlite-bin" 1
  publish_release "v2.0.0" "new-pg-bin"

  # Run 1: force migrate-db failure
  touch "$MOCK_STATE/fail_migrate"
  run_installer DNS_UI_DATABASE_URL="postgres://u:p@127.0.0.1:5432/dnsui?sslmode=disable"
  assert_eq "1" "$LAST_RC" "run1 exit code"

  # Verify staging invariants captured DURING migrate-db execution
  assert_file_exists "$MOCK_STATE/migrate-snapshot.env"
  assert_contains "RUNNER=${FS_BIN}.new" "$MOCK_STATE/migrate-snapshot.env" "migrated using staged binary"
  assert_contains "RUNNER_TAG=new-pg-bin" "$MOCK_STATE/migrate-snapshot.env" "staged binary is candidate"
  assert_contains "LIVE_BIN_VER=v2.0.0" "$MOCK_STATE/migrate-snapshot.env" "live bin untouched during migrate"
  assert_contains "LIVE_DB_ENV=0" "$MOCK_STATE/migrate-snapshot.env" "live database.env absent during migrate"
  assert_contains "STAGED_DB_ENV=1" "$MOCK_STATE/migrate-snapshot.env" "staged database.env present during migrate"
  assert_contains "STAGED_DB_ENV_MODE=600" "$MOCK_STATE/migrate-snapshot.env" "staged database.env mode 600"

  # Verify post-failure rollback preserved everything
  assert_contains "prior-sqlite-bin" "$FS_BIN" "prior binary preserved"
  assert_file_missing "$FS_DIR/database.env"
  assert_file_missing "$FS_DIR/database.env.staging"
  assert_file_missing "${FS_BIN}.new"
  assert_file_missing "$FS_DIR/.sqlite-migrated"
  assert_file_missing "$FS_DIR/.install-state"
  assert_contains "DNS-UI Legacy" "$FS_UNIT" "prior unit preserved"
  assert_file_exists "$MOCK_STATE/service.active"
  assert_eq "v2.0.0" "$(cat "$MOCK_STATE/service.running_ver")" "prior service restarted"
  assert_eq "LEGACY-SQLITE-DATA" "$(cat "$FS_DIR/dns-ui.db")" "sqlite preserved"
  assert_eq "LEGACY-WAL-DATA" "$(cat "$FS_DIR/dns-ui.db-wal")" "sqlite wal preserved"
  assert_eq "LEGACY-SHM-DATA" "$(cat "$FS_DIR/dns-ui.db-shm")" "sqlite shm preserved"
  assert_eq "ORIGINAL-CA-CERT" "$(cat "$FS_DIR/pki/ca.crt")" "pki cert preserved"
  assert_eq "ORIGINAL-CA-KEY" "$(cat "$FS_DIR/pki/ca.key")" "pki key preserved"
  local bak_count
  bak_count=$(find "$FS_DIR" -maxdepth 1 -name 'dns-ui.db.pre-pg-*.bak' | wc -l | tr -d ' ')
  assert_eq "1" "$bak_count" "sqlite backup created"
  local bak_file
  bak_file=$(find "$FS_DIR" -maxdepth 1 -name 'dns-ui.db.pre-pg-*.bak' | head -n 1)
  assert_mode "600" "$bak_file"
  assert_file_exists "${bak_file}-wal"
  assert_file_exists "${bak_file}-shm"

  # Run 2: ordinary retry (same version v2.0.0!), migration now succeeds
  rm -f "$MOCK_STATE/fail_migrate"
  run_installer DNS_UI_DATABASE_URL="postgres://u:p@127.0.0.1:5432/dnsui?sslmode=disable"
  assert_eq "0" "$LAST_RC" "run2 retry exit code"
  assert_contains "new-pg-bin" "$FS_BIN" "new binary activated"
  assert_file_exists "$FS_DIR/database.env"
  assert_mode "600" "$FS_DIR/database.env"
  assert_contains "DNS_UI_DATABASE_URL=postgres://u:p@127.0.0.1:5432/dnsui?sslmode=disable" "$FS_DIR/database.env"
  assert_file_exists "$FS_DIR/.sqlite-migrated"
  assert_mode "600" "$FS_DIR/.sqlite-migrated"
  assert_file_missing "$FS_DIR/.install-state"
  assert_file_missing "${FS_BIN}.pre-upgrade"
  assert_file_missing "$FS_DIR/database.env.staging"
  assert_file_missing "${FS_BIN}.new"
  assert_file_exists "$MOCK_STATE/service.active"
  assert_eq "2" "$(wc -l <"$MOCK_STATE/migrate.log" | tr -d ' ')" "migrate-db ran twice (fail + retry)"

  # Run 3: subsequent run on same version v2.0.0 must report up to date and NOT re-migrate
  run_installer
  assert_eq "0" "$LAST_RC" "run3 exit code"
  assert_contains "up to date" "$LAST_OUT" "run3 up to date"
  assert_eq "2" "$(wc -l <"$MOCK_STATE/migrate.log" | tr -d ' ')" "migrate-db not re-run after completion"
}

test_failed_migration_preserves_stopped_service() {
  setup_env
  seed_legacy_sqlite_panel "v1.0.0" "prior-stopped" 0
  publish_release "v2.0.0" "new-bin"
  touch "$MOCK_STATE/fail_migrate"

  run_installer DNS_UI_DATABASE_URL="postgres://u:p@127.0.0.1:5432/dnsui?sslmode=disable"
  assert_eq "1" "$LAST_RC" "failed migration exit code"
  assert_contains "prior-stopped" "$FS_BIN" "prior binary preserved"
  assert_file_missing "$FS_DIR/database.env"
  assert_file_missing "$MOCK_STATE/service.active"
}

test_failed_service_start_after_migration_rolls_back_and_retries() {
  setup_env
  seed_legacy_sqlite_panel "v1.0.0" "prior-v1" 1
  publish_release "v2.0.0" "new-v2"
  printf 'v2.0.0\n' >"$MOCK_STATE/fail_start_version"

  # Run 1: migrate-db succeeds, but starting v2.0.0 fails -> full rollback!
  run_installer DNS_UI_DATABASE_URL="postgres://u:p@127.0.0.1:5432/dnsui?sslmode=disable"
  assert_eq "1" "$LAST_RC" "failed start exit code"
  assert_contains "prior-v1" "$FS_BIN" "binary rolled back to v1"
  assert_file_missing "$FS_DIR/database.env"
  assert_file_missing "$FS_DIR/.sqlite-migrated"
  assert_file_missing "$FS_DIR/.install-state"
  assert_file_missing "${FS_BIN}.pre-upgrade"
  assert_contains "DNS-UI Legacy" "$FS_UNIT" "unit rolled back"
  assert_file_exists "$MOCK_STATE/service.active"
  assert_eq "v1.0.0" "$(cat "$MOCK_STATE/service.running_ver")" "v1 service restarted"
  assert_eq "LEGACY-SQLITE-DATA" "$(cat "$FS_DIR/dns-ui.db")" "sqlite preserved"

  # Run 2: service start fixed -> ordinary retry succeeds!
  rm -f "$MOCK_STATE/fail_start_version"
  run_installer DNS_UI_DATABASE_URL="postgres://u:p@127.0.0.1:5432/dnsui?sslmode=disable"
  assert_eq "0" "$LAST_RC" "retry exit code"
  assert_contains "new-v2" "$FS_BIN" "binary upgraded to v2"
  assert_file_exists "$FS_DIR/database.env"
  assert_file_exists "$FS_DIR/.sqlite-migrated"
  assert_file_missing "$FS_DIR/.install-state"
  assert_eq "v2.0.0" "$(cat "$MOCK_STATE/service.running_ver")" "v2 service active"
}

test_interrupted_activation_before_db_env_move_recovers_same_version() {
  setup_env
  seed_legacy_sqlite_panel "v1.0.0" "prior-v1" 0
  publish_release "v2.0.0" "new-v2"

  # Simulate SIGKILL right after mv BIN_STAGED -> BIN, BEFORE mv DB_ENV_STAGED -> database.env
  cp -p "$FS_BIN" "${FS_BIN}.pre-upgrade"
  cp -p "$FS_UNIT" "$FS_DIR/.dns-ui.service.pre-upgrade"
  cp "$MOCK_RELEASES/v2.0.0/dns-ui-linux-amd64" "$FS_BIN"
  chmod 755 "$FS_BIN"
  cat >"$FS_DIR/database.env.staging" <<'EOF'
DNS_UI_DATABASE_URL=postgres://recovered:secret@pg.example:5432/dnsui?sslmode=require
DNS_UI_DB_PGBOUNCER=false
EOF
  chmod 600 "$FS_DIR/database.env.staging"
  cat >"$FS_DIR/.install-state" <<'EOF'
PHASE=activating
ROLE=panel
FRESH_INSTALL=0
LEGACY_MIGRATION=1
MIGRATED=1
DB_MODE=external
PRIOR_VERSION=v1.0.0
TARGET_VERSION=v2.0.0
PRIOR_HAD_BIN=1
PRIOR_HAD_DB_ENV=0
PRIOR_HAD_UNIT=1
WAS_ACTIVE=1
SIGNIN_SAVED=0
EOF
  chmod 600 "$FS_DIR/.install-state"

  # Retry with SAME version v2.0.0 and WITHOUT re-passing DNS_UI_DATABASE_URL
  run_installer
  assert_eq "0" "$LAST_RC" "interrupted recovery exit code"
  assert_contains "resuming recovery" "$LAST_OUT" "detected interrupted activation"
  assert_file_exists "$FS_DIR/database.env"
  assert_contains "postgres://recovered:secret@pg.example:5432/dnsui?sslmode=require" "$FS_DIR/database.env"
  assert_file_exists "$FS_DIR/.sqlite-migrated"
  assert_file_missing "$FS_DIR/.install-state"
  assert_file_missing "${FS_BIN}.pre-upgrade"
  assert_file_missing "$FS_DIR/database.env.staging"
  assert_eq "v2.0.0" "$(cat "$MOCK_STATE/service.running_ver")" "v2 active after recovery"
}

test_interrupted_activation_after_db_env_move_rollback_and_recovery() {
  # Subcase A: interrupted AFTER both BIN and database.env moved; retry fails -> rolls back to v1 + removes uncommitted database.env
  setup_env
  seed_legacy_sqlite_panel "v1.0.0" "prior-v1" 0
  publish_release "v2.0.0" "new-v2"

  cp -p "$FS_BIN" "${FS_BIN}.pre-upgrade"
  cp -p "$FS_UNIT" "$FS_DIR/.dns-ui.service.pre-upgrade"
  cp "$MOCK_RELEASES/v2.0.0/dns-ui-linux-amd64" "$FS_BIN"
  chmod 755 "$FS_BIN"
  cat >"$FS_DIR/database.env" <<'EOF'
DNS_UI_DATABASE_URL=postgres://uncommitted:secret@pg.example:5432/dnsui
DNS_UI_DB_PGBOUNCER=false
EOF
  chmod 600 "$FS_DIR/database.env"
  cat >"$FS_DIR/.install-state" <<'EOF'
PHASE=activating
ROLE=panel
FRESH_INSTALL=0
LEGACY_MIGRATION=1
MIGRATED=1
DB_MODE=external
PRIOR_VERSION=v1.0.0
TARGET_VERSION=v2.0.0
PRIOR_HAD_BIN=1
PRIOR_HAD_DB_ENV=0
PRIOR_HAD_UNIT=1
WAS_ACTIVE=1
SIGNIN_SAVED=0
EOF
  chmod 600 "$FS_DIR/.install-state"

  touch "$MOCK_STATE/fail_migrate"
  run_installer
  assert_eq "1" "$LAST_RC" "failed recovery exit code"
  assert_contains "prior-v1" "$FS_BIN" "rolled back to original v1 binary"
  assert_file_missing "$FS_DIR/database.env"
  assert_file_missing "$FS_DIR/.sqlite-migrated"
  assert_file_missing "$FS_DIR/.install-state"
  assert_file_missing "${FS_BIN}.pre-upgrade"
  assert_contains "DNS-UI Legacy" "$FS_UNIT" "unit restored to original"
  assert_file_exists "$MOCK_STATE/service.active"
  assert_eq "v1.0.0" "$(cat "$MOCK_STATE/service.running_ver")" "original v1 service restarted"

  # Subcase B: interrupted AFTER both BIN and database.env moved; retry succeeds (even same version v2.0.0)
  rm -rf "$CURRENT_TMP"
  setup_env
  seed_legacy_sqlite_panel "v1.0.0" "prior-v1" 0
  publish_release "v2.0.0" "new-v2"

  cp -p "$FS_BIN" "${FS_BIN}.pre-upgrade"
  cp -p "$FS_UNIT" "$FS_DIR/.dns-ui.service.pre-upgrade"
  cp "$MOCK_RELEASES/v2.0.0/dns-ui-linux-amd64" "$FS_BIN"
  chmod 755 "$FS_BIN"
  cat >"$FS_DIR/database.env" <<'EOF'
DNS_UI_DATABASE_URL=postgres://uncommitted:secret@pg.example:5432/dnsui
DNS_UI_DB_PGBOUNCER=false
EOF
  chmod 600 "$FS_DIR/database.env"
  cat >"$FS_DIR/.install-state" <<'EOF'
PHASE=activating
ROLE=panel
FRESH_INSTALL=0
LEGACY_MIGRATION=1
MIGRATED=1
DB_MODE=external
PRIOR_VERSION=v1.0.0
TARGET_VERSION=v2.0.0
PRIOR_HAD_BIN=1
PRIOR_HAD_DB_ENV=0
PRIOR_HAD_UNIT=1
WAS_ACTIVE=1
SIGNIN_SAVED=0
EOF
  chmod 600 "$FS_DIR/.install-state"

  run_installer
  assert_eq "0" "$LAST_RC" "successful recovery exit code"
  assert_contains "new-v2" "$FS_BIN" "v2 binary active"
  assert_file_exists "$FS_DIR/database.env"
  assert_contains "postgres://uncommitted:secret@pg.example:5432/dnsui" "$FS_DIR/database.env"
  assert_file_exists "$FS_DIR/.sqlite-migrated"
  assert_file_missing "$FS_DIR/.install-state"
  assert_file_missing "${FS_BIN}.pre-upgrade"
  assert_eq "v2.0.0" "$(cat "$MOCK_STATE/service.running_ver")" "v2 service active"
}

test_interrupted_post_commit_cleanup_does_not_reimport() {
  setup_env
  seed_legacy_sqlite_panel "v2.0.0" "committed-v2" 1
  publish_release "v2.0.0" "committed-v2"

  cp -p "$FS_BIN" "${FS_BIN}.pre-upgrade"
  cat >"$FS_DIR/database.env" <<'EOF'
DNS_UI_DATABASE_URL=postgres://prod:secret@pg.example:5432/dnsui
DNS_UI_DB_PGBOUNCER=false
EOF
  chmod 600 "$FS_DIR/database.env"
  cat >"$FS_DIR/.sqlite-migrated" <<'EOF'
VERSION=v2.0.0
EOF
  chmod 600 "$FS_DIR/.sqlite-migrated"
  cat >"$FS_DIR/.install-state" <<'EOF'
PHASE=activating
ROLE=panel
FRESH_INSTALL=0
LEGACY_MIGRATION=1
MIGRATED=1
DB_MODE=external
PRIOR_VERSION=v1.0.0
TARGET_VERSION=v2.0.0
PRIOR_HAD_BIN=1
PRIOR_HAD_DB_ENV=0
PRIOR_HAD_UNIT=1
WAS_ACTIVE=1
SIGNIN_SAVED=0
EOF
  chmod 600 "$FS_DIR/.install-state"

  run_installer
  assert_eq "0" "$LAST_RC" "post-commit cleanup exit code"
  assert_contains "up to date" "$LAST_OUT" "treated as up to date"
  assert_file_missing "$FS_DIR/.install-state"
  assert_file_missing "${FS_BIN}.pre-upgrade"
  assert_file_missing "$MOCK_STATE/migrate.log"
}

test_existing_postgres_with_leftover_sqlite_does_not_reimport() {
  setup_env
  seed_legacy_sqlite_panel "v2.0.0" "pg-v2" 1
  # Existing PostgreSQL setup WITH leftover dns-ui.db and WITHOUT .sqlite-migrated
  cat >"$FS_DIR/database.env" <<'EOF'
DNS_UI_DATABASE_URL=postgres://prod:keepme@pg.internal:5432/dnsui?sslmode=verify-full
DNS_UI_DB_PGBOUNCER=false
EOF
  chmod 600 "$FS_DIR/database.env"
  publish_release "v2.1.0" "pg-v2.1"

  # First verify rollback on failed start preserves existing PG database.env byte-for-byte
  printf 'v2.1.0\n' >"$MOCK_STATE/fail_start_version"
  run_installer
  assert_eq "1" "$LAST_RC" "failed pg upgrade exit code"
  assert_contains "pg-v2" "$FS_BIN" "pg binary rolled back"
  assert_contains "postgres://prod:keepme@pg.internal:5432/dnsui?sslmode=verify-full" "$FS_DIR/database.env"
  assert_file_missing "$MOCK_STATE/migrate.log"
  assert_file_missing "$MOCK_STATE/docker.log"
  assert_file_missing "$FS_DIR/.install-state"
  assert_eq "v2.0.0" "$(cat "$MOCK_STATE/service.running_ver")" "pg v2.0.0 restarted"

  # Now succeed upgrade to v2.1.0 without touching database.env or migrating sqlite
  rm -f "$MOCK_STATE/fail_start_version"
  run_installer
  assert_eq "0" "$LAST_RC" "pg upgrade exit code"
  assert_contains "pg-v2.1" "$FS_BIN" "pg binary upgraded"
  assert_contains "postgres://prod:keepme@pg.internal:5432/dnsui?sslmode=verify-full" "$FS_DIR/database.env"
  assert_file_missing "$MOCK_STATE/migrate.log"
  assert_file_missing "$MOCK_STATE/docker.log"
  assert_file_missing "$FS_DIR/.sqlite-migrated"
  assert_file_missing "$FS_DIR/.install-state"
  assert_eq "v2.1.0" "$(cat "$MOCK_STATE/service.running_ver")" "pg v2.1.0 active"
}

test_existing_postgres_via_marker_or_systemd_dropin_does_not_reimport() {
  # Subcase A: .sqlite-migrated exists (no database.env) + leftover dns-ui.db
  setup_env
  seed_legacy_sqlite_panel "v2.0.0" "pg-v2" 1
  echo "VERSION=v2.0.0" >"$FS_DIR/.sqlite-migrated"
  chmod 600 "$FS_DIR/.sqlite-migrated"
  publish_release "v2.1.0" "pg-v2.1"

  run_installer
  assert_eq "0" "$LAST_RC" "marker pg upgrade exit code"
  assert_contains "pg-v2.1" "$FS_BIN" "upgraded to v2.1"
  assert_file_missing "$MOCK_STATE/migrate.log"
  assert_file_missing "$MOCK_STATE/docker.log"
  assert_file_missing "$FS_DIR/database.env"

  # Subcase B: systemd drop-in defines DNS_UI_DATABASE_URL (no database.env, no marker) + leftover dns-ui.db
  rm -rf "$CURRENT_TMP"
  setup_env
  seed_legacy_sqlite_panel "v2.0.0" "pg-v2" 1
  mkdir -p "${FS_UNIT}.d"
  cat >"${FS_UNIT}.d/db.conf" <<'EOF'
[Service]
Environment=DNS_UI_DATABASE_URL=postgres://dropin:secret@pg.internal:5432/dnsui
EOF
  publish_release "v2.1.0" "pg-v2.1"

  run_installer
  assert_eq "0" "$LAST_RC" "dropin pg upgrade exit code"
  assert_contains "pg-v2.1" "$FS_BIN" "upgraded to v2.1"
  assert_file_missing "$MOCK_STATE/migrate.log"
  assert_file_missing "$MOCK_STATE/docker.log"
  assert_file_missing "$FS_DIR/database.env"
}

test_docker_legacy_migration_failure_and_retry_reuses_credentials() {
  setup_env
  seed_legacy_sqlite_panel "v1.0.0" "prior-v1" 1
  publish_release "v2.0.0" "new-v2"

  # Run 1: docker starts, generates DB_DIR/.env, then migrate-db fails
  touch "$MOCK_STATE/fail_migrate"
  run_installer DNS_UI_DB_MODE=docker
  assert_eq "1" "$LAST_RC" "docker migration fail exit code"
  assert_file_exists "$FS_DB_DIR/.env"
  local first_env
  first_env=$(cat "$FS_DB_DIR/.env")
  assert_contains "prior-v1" "$FS_BIN" "prior binary preserved"
  assert_file_missing "$FS_DIR/database.env"
  assert_file_missing "$FS_DIR/.sqlite-migrated"
  assert_file_exists "$MOCK_STATE/service.active"

  # Run 2: retry succeeds and reuses exact same docker DB password
  rm -f "$MOCK_STATE/fail_migrate"
  run_installer DNS_UI_DB_MODE=docker
  assert_eq "0" "$LAST_RC" "docker migration retry exit code"
  assert_eq "$first_env" "$(cat "$FS_DB_DIR/.env")" "docker .env password reused"
  assert_contains "127.0.0.1:5432" "$MOCK_STATE/migrate.log" "migrate used direct PG port 5432"
  assert_contains "127.0.0.1:6432" "$FS_DIR/database.env" "database.env uses pgbouncer port 6432"
  assert_contains "DNS_UI_DB_PGBOUNCER=true" "$FS_DIR/database.env" "pgbouncer enabled"
  assert_file_exists "$FS_DIR/.sqlite-migrated"
  assert_file_missing "$FS_DIR/.install-state"
}

test_fresh_panel_install_docker_and_external() {
  # Fresh install (Docker mode)
  setup_env
  publish_release "v2.0.0" "fresh-v2"

  run_installer DNS_UI_DB_MODE=docker DNS_UI_USERNAME=adminuser DNS_UI_PASSWORD=supersecretpass DNS_UI_PORT=2053 DNS_UI_PATH=/panel/
  assert_eq "0" "$LAST_RC" "fresh docker install exit code"
  assert_contains "fresh-v2" "$FS_BIN" "binary installed"
  assert_file_exists "$FS_DIR/database.env"
  assert_mode "600" "$FS_DIR/database.env"
  assert_contains "127.0.0.1:6432" "$FS_DIR/database.env"
  assert_file_exists "$FS_DB_DIR/compose.yaml"
  assert_file_exists "$FS_UNIT"
  assert_file_exists "$MOCK_STATE/setting.log"
  assert_contains "--username adminuser --port 2053 --path /panel/" "$MOCK_STATE/setting.log"
  assert_file_missing "$MOCK_STATE/migrate.log"
  assert_file_missing "$FS_DIR/.sqlite-migrated"
  assert_file_missing "$FS_DIR/.install-state"
  assert_file_exists "$MOCK_STATE/service.active"

  # Fresh install (External DB + local DNS_UI_BIN)
  rm -rf "$CURRENT_TMP"
  setup_env
  local local_bin="$TEST_ROOT/local-dns-ui"
  make_mock_binary "$local_bin" "v2.2.0" "local-v2.2"

  run_installer DNS_UI_BIN="$local_bin" \
    DNS_UI_DATABASE_URL="postgres://ext:pw@db.example:5432/dnsui?sslmode=require" \
    DNS_UI_USERNAME=extadmin DNS_UI_PASSWORD=extpassword123 DNS_UI_PORT=2083 DNS_UI_PATH=/adm/
  assert_eq "0" "$LAST_RC" "fresh external install exit code"
  assert_contains "local-v2.2" "$FS_BIN" "local binary installed"
  assert_file_exists "$FS_DIR/database.env"
  assert_contains "postgres://ext:pw@db.example:5432/dnsui?sslmode=require" "$FS_DIR/database.env"
  assert_file_missing "$MOCK_STATE/docker.log"
  assert_file_missing "$MOCK_STATE/migrate.log"
  assert_file_missing "$FS_DIR/.install-state"
  assert_file_exists "$MOCK_STATE/setting.log"
  assert_eq "v2.2.0" "$(cat "$MOCK_STATE/service.running_ver")" "fresh service active"
}

test_node_install_update_and_rollback() {
  setup_env
  make_mock_binary "$FS_BIN" "v2.0.0" "node-v2.0"
  mkdir -p "$FS_DIR/node"
  printf '{"name":"edge-1","port":8443}\n' >"$FS_DIR/node/node.json"
  # Even with a stray dns-ui.db, a node must never run panel migration or database setup.
  printf 'STRAY-DB' >"$FS_DIR/dns-ui.db"
  cat >"$FS_UNIT" <<EOF
[Unit]
Description=DNS-UI Node

[Service]
ExecStart=$FS_BIN run
EOF
  echo 1 >"$MOCK_STATE/service.active"
  printf 'v2.0.0\n' >"$MOCK_STATE/service.running_ver"
  publish_release "v2.1.0" "node-v2.1"

  # Failed node update rolls back cleanly
  printf 'v2.1.0\n' >"$MOCK_STATE/fail_start_version"
  run_installer
  assert_eq "1" "$LAST_RC" "failed node update exit code"
  assert_contains "node-v2.0" "$FS_BIN" "node binary rolled back"
  assert_contains "DNS-UI Node" "$FS_UNIT" "node unit rolled back"
  assert_file_missing "$FS_DIR/database.env"
  assert_file_missing "$MOCK_STATE/migrate.log"
  assert_file_missing "$MOCK_STATE/docker.log"
  assert_file_missing "$MOCK_STATE/setting.log"
  assert_file_missing "$FS_DIR/.install-state"
  assert_eq "v2.0.0" "$(cat "$MOCK_STATE/service.running_ver")" "old node service active"

  # Successful node update
  rm -f "$MOCK_STATE/fail_start_version"
  run_installer
  assert_eq "0" "$LAST_RC" "node update exit code"
  assert_contains "node-v2.1" "$FS_BIN" "node binary upgraded"
  assert_file_missing "$FS_DIR/database.env"
  assert_file_missing "$MOCK_STATE/migrate.log"
  assert_file_missing "$MOCK_STATE/docker.log"
  assert_file_missing "$MOCK_STATE/setting.log"
  assert_file_missing "$FS_DIR/.install-state"
  assert_file_missing "$FS_DIR/.sqlite-migrated"
  assert_eq "v2.1.0" "$(cat "$MOCK_STATE/service.running_ver")" "new node service active"
}

test_interrupted_pg_panel_activation_recovers_and_rolls_back() {
  setup_env
  seed_legacy_sqlite_panel "v2.0.0" "pg-v2.0" 0
  cat >"$FS_DIR/database.env" <<'EOF'
DNS_UI_DATABASE_URL=postgres://prod:secret@pg.internal:5432/dnsui
DNS_UI_DB_PGBOUNCER=false
EOF
  chmod 600 "$FS_DIR/database.env"
  publish_release "v2.1.0" "pg-v2.1"

  # Simulate SIGKILL mid-activation of a regular PG panel upgrade (v2.0.0 -> v2.1.0)
  cp -p "$FS_BIN" "${FS_BIN}.pre-upgrade"
  cp -p "$FS_DIR/database.env" "$FS_DIR/.database.env.pre-upgrade"
  cp -p "$FS_UNIT" "$FS_DIR/.dns-ui.service.pre-upgrade"
  cp "$MOCK_RELEASES/v2.1.0/dns-ui-linux-amd64" "$FS_BIN"
  chmod 755 "$FS_BIN"
  cat >"$FS_DIR/.install-state" <<'EOF'
PHASE=activating
ROLE=panel
FRESH_INSTALL=0
LEGACY_MIGRATION=0
MIGRATED=0
DB_MODE=
PRIOR_VERSION=v2.0.0
TARGET_VERSION=v2.1.0
PRIOR_HAD_BIN=1
PRIOR_HAD_DB_ENV=1
PRIOR_HAD_UNIT=1
WAS_ACTIVE=1
SIGNIN_SAVED=0
EOF
  chmod 600 "$FS_DIR/.install-state"

  # Retry with same version v2.1.0 when start fails -> rolls back to v2.0.0 and preserves database.env
  printf 'v2.1.0\n' >"$MOCK_STATE/fail_start_version"
  run_installer
  assert_eq "1" "$LAST_RC" "pg interrupted recovery fail exit code"
  assert_contains "pg-v2.0" "$FS_BIN" "rolled back to v2.0"
  assert_contains "postgres://prod:secret@pg.internal:5432/dnsui" "$FS_DIR/database.env"
  assert_file_missing "$MOCK_STATE/migrate.log"
  assert_file_missing "$FS_DIR/.install-state"
  assert_eq "v2.0.0" "$(cat "$MOCK_STATE/service.running_ver")" "v2.0 service restarted"

  # Re-seed interrupted PG activation and succeed with same version v2.1.0
  rm -f "$MOCK_STATE/fail_start_version" "$MOCK_STATE/service.active" "$MOCK_STATE/service.running_ver"
  cp -p "$FS_BIN" "${FS_BIN}.pre-upgrade"
  cp -p "$FS_DIR/database.env" "$FS_DIR/.database.env.pre-upgrade"
  cp -p "$FS_UNIT" "$FS_DIR/.dns-ui.service.pre-upgrade"
  cp "$MOCK_RELEASES/v2.1.0/dns-ui-linux-amd64" "$FS_BIN"
  chmod 755 "$FS_BIN"
  cat >"$FS_DIR/.install-state" <<'EOF'
PHASE=activating
ROLE=panel
FRESH_INSTALL=0
LEGACY_MIGRATION=0
MIGRATED=0
DB_MODE=
PRIOR_VERSION=v2.0.0
TARGET_VERSION=v2.1.0
PRIOR_HAD_BIN=1
PRIOR_HAD_DB_ENV=1
PRIOR_HAD_UNIT=1
WAS_ACTIVE=1
SIGNIN_SAVED=0
EOF
  chmod 600 "$FS_DIR/.install-state"

  run_installer
  assert_eq "0" "$LAST_RC" "pg interrupted recovery success exit code"
  assert_contains "pg-v2.1" "$FS_BIN" "v2.1 activated"
  assert_contains "postgres://prod:secret@pg.internal:5432/dnsui" "$FS_DIR/database.env"
  assert_file_missing "$MOCK_STATE/migrate.log"
  assert_file_missing "$FS_DIR/.install-state"
  assert_eq "v2.1.0" "$(cat "$MOCK_STATE/service.running_ver")" "v2.1 service active"
}

test_interrupted_activation_preserves_state_on_early_abort() {
  setup_env
  seed_legacy_sqlite_panel "v1.0.0" "prior-v1" 0
  publish_release "v2.0.0" "new-v2"

  cp -p "$FS_BIN" "${FS_BIN}.pre-upgrade"
  cp -p "$FS_UNIT" "$FS_DIR/.dns-ui.service.pre-upgrade"
  cp "$MOCK_RELEASES/v2.0.0/dns-ui-linux-amd64" "$FS_BIN"
  chmod 755 "$FS_BIN"
  cat >"$FS_DIR/database.env.staging" <<'EOF'
DNS_UI_DATABASE_URL=postgres://keepstaged:secret@pg.example:5432/dnsui
DNS_UI_DB_PGBOUNCER=false
EOF
  chmod 600 "$FS_DIR/database.env.staging"
  cat >"$FS_DIR/.install-state" <<'EOF'
PHASE=activating
ROLE=panel
FRESH_INSTALL=0
LEGACY_MIGRATION=1
MIGRATED=1
DB_MODE=external
PRIOR_VERSION=v1.0.0
TARGET_VERSION=v2.0.0
PRIOR_HAD_BIN=1
PRIOR_HAD_DB_ENV=0
PRIOR_HAD_UNIT=1
WAS_ACTIVE=1
SIGNIN_SAVED=0
EOF
  chmod 600 "$FS_DIR/.install-state"

  # Fail early in find_release before mutation begins -> must preserve recovery state and staged env
  touch "$MOCK_STATE/fail_curl_latest"
  run_installer
  assert_eq "1" "$LAST_RC" "early abort exit code"
  assert_file_exists "$FS_DIR/.install-state"
  assert_file_exists "${FS_BIN}.pre-upgrade"
  assert_file_exists "$FS_DIR/database.env.staging"
  assert_file_exists "$FS_DIR/.dns-ui.service.pre-upgrade"

  # Once network recovers, retry still completes cleanly
  rm -f "$MOCK_STATE/fail_curl_latest"
  run_installer
  assert_eq "0" "$LAST_RC" "recovery after early abort exit code"
  assert_file_exists "$FS_DIR/database.env"
  assert_contains "postgres://keepstaged:secret@pg.example:5432/dnsui" "$FS_DIR/database.env"
  assert_file_exists "$FS_DIR/.sqlite-migrated"
  assert_file_missing "$FS_DIR/.install-state"
}

test_failed_docker_setup_does_not_stop_service_or_touch_live_files() {
  setup_env
  seed_legacy_sqlite_panel "v1.0.0" "prior-v1" 1
  publish_release "v2.0.0" "new-v2"
  touch "$MOCK_STATE/fail_docker_up"

  run_installer DNS_UI_DB_MODE=docker
  assert_eq "1" "$LAST_RC" "failed docker setup exit code"
  assert_contains "prior-v1" "$FS_BIN" "prior binary untouched"
  assert_file_missing "$FS_DIR/database.env"
  assert_file_missing "$FS_DIR/database.env.staging"
  assert_file_missing "${FS_BIN}.new"
  assert_file_missing "$FS_DIR/.install-state"
  assert_file_exists "$MOCK_STATE/service.active"
  assert_not_contains "systemctl stop dns-ui" "$MOCK_STATE/systemctl.log" "service was never stopped"
}

run_test() {
  local name=$1
  CURRENT_TMP=''
  if ( trap cleanup_suite EXIT; "$name" ); then
    printf 'PASS: %s\n' "$name"
    PASS_COUNT=$((PASS_COUNT + 1))
  else
    printf 'FAILED: %s\n' "$name" >&2
    FAIL_COUNT=$((FAIL_COUNT + 1))
  fi
}

main() {
  bash -n "$INSTALL_SH"

  local tests=(
    test_failed_migration_preserves_state_and_retries_same_version
    test_failed_migration_preserves_stopped_service
    test_failed_service_start_after_migration_rolls_back_and_retries
    test_interrupted_activation_before_db_env_move_recovers_same_version
    test_interrupted_activation_after_db_env_move_rollback_and_recovery
    test_interrupted_post_commit_cleanup_does_not_reimport
    test_interrupted_pg_panel_activation_recovers_and_rolls_back
    test_interrupted_activation_preserves_state_on_early_abort
    test_failed_docker_setup_does_not_stop_service_or_touch_live_files
    test_existing_postgres_with_leftover_sqlite_does_not_reimport
    test_existing_postgres_via_marker_or_systemd_dropin_does_not_reimport
    test_docker_legacy_migration_failure_and_retry_reuses_credentials
    test_fresh_panel_install_docker_and_external
    test_node_install_update_and_rollback
  )

  local t
  for t in "${tests[@]}"; do
    run_test "$t"
  done

  printf '\n%d passed, %d failed\n' "$PASS_COUNT" "$FAIL_COUNT"
  [ "$FAIL_COUNT" = 0 ]
}

main "$@"
