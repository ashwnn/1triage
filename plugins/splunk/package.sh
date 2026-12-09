#!/bin/sh
# Build a Splunk .spl package (a gzipped tar archive) for TA-1triage.

set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
APP_DIR="$ROOT/TA-1triage"
DIST_DIR="$ROOT/dist"

required_files="
$APP_DIR/default/app.conf
$APP_DIR/default/alert_actions.conf
$APP_DIR/README/alert_actions.conf.spec
$APP_DIR/metadata/default.meta
$APP_DIR/bin/triage_alert.py
"

for file in $required_files; do
    if [ ! -f "$file" ]; then
        echo "missing required app file: $file" >&2
        exit 1
    fi
done

if grep -Eq '^param\.tenant_token[[:space:]]*=[[:space:]]*[^[:space:]]' "$APP_DIR/default/alert_actions.conf"; then
    echo "refusing to package: param.tenant_token has a non-empty default" >&2
    exit 1
fi

if grep -R -E 'BEGIN (RSA |EC |OPENSSH |)?PRIVATE KEY|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.' "$APP_DIR" >/dev/null 2>&1; then
    echo "refusing to package: app tree contains material that looks like a secret" >&2
    exit 1
fi

python3 - "$APP_DIR/bin/triage_alert.py" "$APP_DIR/bin/test_triage_alert.py" <<'PY'
import pathlib
import sys

for name in sys.argv[1:]:
    path = pathlib.Path(name)
    compile(path.read_bytes(), str(path), "exec")
print("python syntax OK")
PY

VERSION=${VERSION:-$(sed -n 's/^version = //p' "$APP_DIR/default/app.conf" | head -n 1)}
case "$VERSION" in
    ''|*[!0-9A-Za-z.+-]*)
        echo "invalid or missing version: $VERSION" >&2
        exit 1
        ;;
esac

STAGE=$(mktemp -d "${TMPDIR:-/tmp}/TA-1triage-package.XXXXXX")
trap 'rm -rf "$STAGE"' EXIT HUP INT TERM
cp -R "$APP_DIR" "$STAGE/TA-1triage"
find "$STAGE/TA-1triage" -type d -name '__pycache__' -prune -exec rm -rf {} + 2>/dev/null || true
find "$STAGE/TA-1triage" \( -name '*.pyc' -o -name '.DS_Store' \) -type f -delete 2>/dev/null || true

mkdir -p "$DIST_DIR"
OUTPUT="$DIST_DIR/TA-1triage-$VERSION.spl"
rm -f "$OUTPUT"
(
    cd "$STAGE"
    COPYFILE_DISABLE=1 tar -czf "$OUTPUT" TA-1triage
)

printf '%s\n' "built $OUTPUT"
printf '%s\n' "inspect with: tar -tzf \"$OUTPUT\""
