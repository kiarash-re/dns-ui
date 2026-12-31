#!/usr/bin/env bash
# Debian/Ubuntu package layout. Never source the services' configuration files.
set -euo pipefail
umask 077

usage() {
  echo "Usage: $0 [--dry-run] [--offline-root DIR]"
  echo "  --offline-root edits a staged filesystem only, without systemctl."
}
dry=0
root=/
offline=0
while (($#)); do
  case "$1" in
    --dry-run) dry=1 ;;
    --offline-root)
      (($# >= 2)) && [[ -d $2 ]] || { usage >&2; exit 2; }
      root=$(cd -- "$2" && pwd -P)
      [[ $root != / ]] || { echo "Refusing / as offline root" >&2; exit 2; }
      offline=1
      shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
  esac
  shift
done

if ((dry)); then echo 'Dry run. No files or services will change.'; fi
echo 'Prometheus 127.0.0.1:9090 with 30d / 5GB retention'
echo 'Grafana 127.0.0.1:3000 with allow_sign_up = false'
if ((!dry && !offline)); then
  ((EUID == 0)) || { echo 'Run as root to apply.' >&2; exit 1; }
  command -v ss >/dev/null
  for unit in prometheus grafana-server; do
    systemctl is-active --quiet "$unit" || { echo "$unit must be running" >&2; exit 1; }
  done
fi

# Explicitly support simple single-line ARGS. Refuse ambiguous quoting and
# expansions instead of silently changing how systemd splits unrelated flags.
python3 -I - "$root" "$dry" "$offline" <<'PY'
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile

root = Path(sys.argv[1])
dry, offline = (bool(int(v)) for v in sys.argv[2:])
flags = {
    "--web.listen-address": "127.0.0.1:9090",
    "--storage.tsdb.retention.time": "30d",
    "--storage.tsdb.retention.size": "5GB",
}

def prometheus(text):
    lines = text.splitlines()
    matches = [i for i, line in enumerate(lines) if re.match(r"^\s*(?:export\s+)?ARGS\b", line)]
    if len(matches) > 1:
        sys.exit("Multiple Prometheus ARGS assignments. Review manually.")
    args = []
    if matches:
        line = lines[matches[0]]
        match = re.fullmatch(r"""\s*ARGS\s*=\s*(["']?)([^"'$\\\x60;#]*)\1\s*(?:#.*)?""", line)
        if not match:
            sys.exit("Unsupported Prometheus ARGS syntax. Review manually.")
        args = match[2].split()
    keep = []
    tokens = iter(args)
    for token in tokens:
        key, equals, _ = token.partition("=")
        if key in flags or key == "--storage.tsdb.retention":
            if not equals and next(tokens, "--").startswith("-"):
                sys.exit("Missing value for " + key)
        elif token == "--":
            sys.exit("Unsupported end-of-options marker in Prometheus ARGS.")
        else:
            keep.append(token)
    keep.extend(k + "=" + v for k, v in flags.items())
    assignment = 'ARGS="' + " ".join(keep) + '"'
    if matches:
        lines[matches[0]] = assignment
    else:
        lines.append(assignment)
    return "\n".join(lines) + "\n"

def grafana(text):
    sections = {
        "server": {"http_addr": "127.0.0.1", "http_port": "3000"},
        "users": {"allow_sign_up": "false"},
    }
    lines = []
    section = ""
    seen = set()
    for line in text.splitlines():
        header = re.match(r"^\s*\[([^]]+)\]", line)
        if header:
            section = header[1].strip().lower()
            if section in sections:
                if section in seen:
                    sys.exit("Duplicate Grafana section [" + section + "]")
                seen.add(section)
                lines.append(line)
                lines.extend(k + " = " + v for k, v in sections[section].items())
                continue
        if line.partition("=")[0].strip().lower() not in sections.get(section, {}):
            lines.append(line)
    for section, settings in sections.items():
        if section not in seen:
            lines.append("[" + section + "]")
            lines.extend(k + " = " + v for k, v in settings.items())
    return "\n".join(lines) + "\n"

changes = []
for name, service, edit in [
    ("etc/default/prometheus", "prometheus", prometheus),
    ("etc/grafana/grafana.ini", "grafana-server", grafana),
]:
    path = root / name
    if path.resolve() != path or not path.is_file():
        if dry:
            print("Cannot preview missing or symlinked file:", path)
            continue
        sys.exit("Expected a regular package configuration file at " + str(path))
    old = path.read_text()
    new = edit(old)
    if new != old:
        changes.append((path, service, new))
        print("Would update" if dry else "Updating", path)
    else:
        print("Unchanged", path)

if dry:
    sys.exit(0)

# Keep a private backup per changed file. Rename within the same directory
# so readers never see a partially written configuration.
for path, service, new in changes:
    info = path.stat()
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=path.name + ".bak.", delete=False) as backup:
        with path.open("rb") as source:
            shutil.copyfileobj(source, backup)
        print("Backup:", backup.name, flush=True)
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as tmp:
        try:
            tmp.write(new)
            tmp.flush()
            os.fchown(tmp.fileno(), info.st_uid, info.st_gid)
            os.fchmod(tmp.fileno(), stat.S_IMODE(info.st_mode))
            os.replace(tmp.name, path)
        finally:
            if os.path.exists(tmp.name):
                os.unlink(tmp.name)

if changes and not offline:
    subprocess.run(["systemctl", "restart", *(service for _, service, _ in changes)], check=True)
PY

cat <<'VERIFY'
Verify the target host after applying:
  systemctl is-active prometheus grafana-server
  ss -ltnp '( sport = :9090 or sport = :3000 )'
  curl -fsS http://127.0.0.1:9090/-/ready
  curl -fsS http://127.0.0.1:9090/api/v1/status/flags
  curl -fsS http://127.0.0.1:3000/api/health
VERIFY

if ((!dry && !offline)); then
  # Service overrides can supersede both package files. Check actual sockets.
  for _ in {1..30}; do
    listeners=$(ss -H -ltn '( sport = :9090 or sport = :3000 )' | awk '{print $4}' | sort -u)
    if [[ $listeners == $'127.0.0.1:3000\n127.0.0.1:9090' ]]; then
      echo 'Verified both loopback listeners.'
      exit 0
    fi
    sleep 1
  done
  echo 'Unexpected or missing listeners. Inspect service overrides, logs and firewall.' >&2
  exit 1
fi
