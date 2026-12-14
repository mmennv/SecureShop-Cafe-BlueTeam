#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
if [ -d .venv/bin ]; then PATH="$PWD/.venv/bin:$PATH"; export PATH; fi
export SEMGREP_SEND_METRICS=off
export SEMGREP_ENABLE_VERSION_CHECK=0
scan_state=$(mktemp -d)
trap 'rm -f "$scan_state/settings.yml" "$scan_state/semgrep.log"; rmdir "$scan_state"' EXIT
export SEMGREP_SETTINGS_FILE="$scan_state/settings.yml"
export SEMGREP_LOG_FILE="$scan_state/semgrep.log"
if [ -z "${SSL_CERT_FILE:-}" ] && [ -r /etc/ssl/cert.pem ]; then
    export SSL_CERT_FILE=/etc/ssl/cert.pem
fi
output=${1:-evidence/scans}
mkdir -p "$output"

bandit --version > "$output/bandit-version.txt"
semgrep --version > "$output/semgrep-version.txt"

set -- app.py auth_security.py authorization.py authorization_demo.py blue_security.py manage_saml.py passkey_security.py saml_security.py scripts/seed_demo.py
shasum -a 256 "$@" rules/fstring-sql.yml tests/scan_fixtures/fstring-sql.py > "$output/source-sha256.txt"
bandit_status=0
bandit -q -f json -o "$output/bandit.json" "$@" > "$output/bandit-console.txt" 2>&1 || bandit_status=$?
control_status=0
bandit -q -t B608 -f json -o "$output/bandit-control.json" tests/scan_fixtures/fstring-sql.py \
    > "$output/bandit-control-console.txt" 2>&1 || control_status=$?
rule_status=0
semgrep --test --json --metrics=off --disable-version-check \
    --config rules/fstring-sql.yml tests/scan_fixtures/fstring-sql.py \
    > "$output/semgrep-control.json" 2> "$output/semgrep-rule.txt" || rule_status=$?
printf 'Semgrep rule verification exit=%s. Expected and reported match lines are in semgrep-control.json.\n' \
    "$rule_status" >> "$output/semgrep-rule.txt"
python3 - "$output/semgrep-control.json" <<'PY'
from pathlib import Path
import sys

report = Path(sys.argv[1])
report.write_text(report.read_text().replace(str(Path.cwd()) + '/', ''))
PY
semgrep_status=0
semgrep scan --metrics=off --disable-version-check --no-git-ignore --error --config rules/fstring-sql.yml \
  --json --output "$output/semgrep.json" "$@" > "$output/semgrep-console.txt" 2>&1 || semgrep_status=$?
printf 'Bandit exit=%s\nBandit fixture exit=%s\nSemgrep rule test exit=%s\nSemgrep project scan exit=%s\n' \
  "$bandit_status" "$control_status" "$rule_status" "$semgrep_status" | tee "$output/static-status.txt"
test "$bandit_status:$control_status:$rule_status:$semgrep_status" = '0:1:0:0'
