#!/bin/sh
# Install the Wazuh custom-1triage integration script and generate a config snippet.
# The tenant token is written only to the local, root-readable snippet file;
# it is never printed by this installer.

set -eu

usage() {
    cat >&2 <<'EOF'
Usage: install.sh [--wazuh-home /var/ossec] [--non-interactive] [--restart]

Environment for non-interactive use:
  ONETRIAGE_BASE_URL          Hosted 1triage base URL or full /v1/ingest/wazuh URL
  ONETRIAGE_TENANT_TOKEN      Tenant ingestion token (required; never echoed)
  ONETRIAGE_INSTALLATION_ID   Optional stable installation identifier
  WAZUH_HOME                  Wazuh home (default /var/ossec)

The installer copies bin/custom-1triage and writes:
  $WAZUH_HOME/etc/1triage-integration.json
  $WAZUH_HOME/etc/1triage-integration.snippet.xml

It deliberately does not rewrite ossec.conf automatically. Merge the generated
snippet into the <ossec_config> section of ossec.conf, then restart wazuh-manager.
EOF
}

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
WAZUH_HOME=${WAZUH_HOME:-/var/ossec}
NON_INTERACTIVE=0
RESTART=0

while [ "$#" -gt 0 ]; do
    case "$1" in
        --wazuh-home)
            [ "$#" -ge 2 ] || { usage; exit 2; }
            WAZUH_HOME=$2
            shift 2
            ;;
        --non-interactive)
            NON_INTERACTIVE=1
            shift
            ;;
        --restart)
            RESTART=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown argument: $1" >&2
            usage
            exit 2
            ;;
    esac
done

if [ "$(id -u)" != "0" ]; then
    echo "This installer must run as root because it writes under $WAZUH_HOME." >&2
    exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
    echo "python3 is required for the integration script and installer helpers." >&2
    exit 1
fi

ONETRIAGE_BASE_URL=${ONETRIAGE_BASE_URL-}
ONETRIAGE_TENANT_TOKEN=${ONETRIAGE_TENANT_TOKEN-}
ONETRIAGE_INSTALLATION_ID=${ONETRIAGE_INSTALLATION_ID-}

if [ -z "$ONETRIAGE_BASE_URL" ] && [ "$NON_INTERACTIVE" -eq 0 ]; then
    printf '%s' "Hosted 1triage base URL (for example https://1triage.example.com): " >&2
    IFS= read -r ONETRIAGE_BASE_URL
fi

if [ -z "$ONETRIAGE_TENANT_TOKEN" ] && [ "$NON_INTERACTIVE" -eq 0 ]; then
    printf '%s' "Tenant ingestion token: " >&2
    if command -v stty >/dev/null 2>&1; then
        stty -echo
        IFS= read -r ONETRIAGE_TENANT_TOKEN
        stty echo
        printf '\n' >&2
    else
        IFS= read -r ONETRIAGE_TENANT_TOKEN
    fi
fi

if [ -z "$ONETRIAGE_BASE_URL" ] || [ -z "$ONETRIAGE_TENANT_TOKEN" ]; then
    echo "ONETRIAGE_BASE_URL and ONETRIAGE_TENANT_TOKEN are required." >&2
    exit 2
fi

case "$ONETRIAGE_TENANT_TOKEN" in
    *[[:space:]]*)
        echo "Tenant token must not contain whitespace." >&2
        exit 2
        ;;
esac

trimmed_base=$(printf '%s' "$ONETRIAGE_BASE_URL" | sed 's:/*$::')
case "$trimmed_base" in
    */v1/ingest/*)
        ENDPOINT=$trimmed_base
        ;;
    *)
        ENDPOINT="$trimmed_base/v1/ingest/wazuh"
        ;;
esac

python3 - "$ENDPOINT" <<'PY'
import sys
import urllib.parse

url = sys.argv[1]
parsed = urllib.parse.urlsplit(url)
if parsed.scheme not in ("https", "http") or not parsed.netloc:
    raise SystemExit("invalid ingestion endpoint URL")
if parsed.scheme == "http" and parsed.hostname not in ("localhost", "127.0.0.1", "::1"):
    raise SystemExit("plain HTTP is only accepted for localhost test endpoints")
PY

if [ -z "$ONETRIAGE_INSTALLATION_ID" ]; then
    ONETRIAGE_INSTALLATION_ID=$(python3 -c 'import uuid; print(uuid.uuid4())')
fi

if getent group wazuh >/dev/null 2>&1; then
    WAZUH_GROUP=wazuh
elif getent group ossec >/dev/null 2>&1; then
    WAZUH_GROUP=ossec
elif grep -q '^wazuh:' /etc/group 2>/dev/null; then
    WAZUH_GROUP=wazuh
elif grep -q '^ossec:' /etc/group 2>/dev/null; then
    WAZUH_GROUP=ossec
else
    echo "Could not find a wazuh or ossec group." >&2
    exit 1
fi

[ -d "$WAZUH_HOME" ] || { echo "Wazuh home does not exist: $WAZUH_HOME" >&2; exit 1; }
[ -d "$WAZUH_HOME/etc" ] || mkdir -p "$WAZUH_HOME/etc"
[ -d "$WAZUH_HOME/integrations" ] || mkdir -p "$WAZUH_HOME/integrations"

install -m 750 -o root -g "$WAZUH_GROUP" \
    "$SCRIPT_DIR/bin/custom-1triage" \
    "$WAZUH_HOME/integrations/custom-1triage"

umask 077
ONETRIAGE_ENDPOINT="$ENDPOINT" \
ONETRIAGE_INSTALLATION_ID="$ONETRIAGE_INSTALLATION_ID" \
ONETRIAGE_CONFIG_PATH="$WAZUH_HOME/etc/1triage-integration.json" \
python3 <<'PY'
import json
import os

path = os.environ["ONETRIAGE_CONFIG_PATH"]
config = {
    "schema": "1triage-wazuh-config/v1",
    "endpoint": os.environ["ONETRIAGE_ENDPOINT"],
    "installation_id": os.environ["ONETRIAGE_INSTALLATION_ID"],
    "token_source": "wazuh-ossec-conf-api-key",
}
with open(path, "w", encoding="utf-8") as handle:
    json.dump(config, handle, indent=2, sort_keys=True)
    handle.write("\n")
os.chmod(path, 0o640)
PY

ONETRIAGE_ENDPOINT="$ENDPOINT" \
ONETRIAGE_TENANT_TOKEN="$ONETRIAGE_TENANT_TOKEN" \
ONETRIAGE_SNIPPET_PATH="$WAZUH_HOME/etc/1triage-integration.snippet.xml" \
python3 <<'PY'
import os
from xml.sax.saxutils import escape

endpoint = escape(os.environ["ONETRIAGE_ENDPOINT"])
token = escape(os.environ["ONETRIAGE_TENANT_TOKEN"])
snippet = f"""<!-- Merge this block into the <ossec_config> section of ossec.conf. -->
<integration>
  <name>custom-1triage</name>
  <hook_url>{endpoint}</hook_url>
  <api_key>{token}</api_key>
  <alert_format>json</alert_format>
  <!-- Optional filters may further narrow which alerts invoke the script: -->
  <!-- <level>7</level> -->
  <!-- <rule_id>5710,5712</rule_id> -->
  <!-- <group>authentication_failed</group> -->
</integration>
"""
path = os.environ["ONETRIAGE_SNIPPET_PATH"]
with open(path, "w", encoding="utf-8") as handle:
    handle.write(snippet)
os.chmod(path, 0o640)
PY

chown root:"$WAZUH_GROUP" \
    "$WAZUH_HOME/etc/1triage-integration.json" \
    "$WAZUH_HOME/etc/1triage-integration.snippet.xml" 2>/dev/null || true
chmod 750 "$WAZUH_HOME/integrations/custom-1triage"
chmod 640 "$WAZUH_HOME/etc/1triage-integration.json" \
    "$WAZUH_HOME/etc/1triage-integration.snippet.xml"

if [ "$RESTART" -eq 1 ]; then
    if command -v systemctl >/dev/null 2>&1; then
        systemctl restart wazuh-manager
    else
        service wazuh-manager restart
    fi
fi

printf '%s\n' "Installed custom-1triage as root:$WAZUH_GROUP under $WAZUH_HOME/integrations."
printf '%s\n' "Installation id: $ONETRIAGE_INSTALLATION_ID"
printf '%s\n' "Wrote config: $WAZUH_HOME/etc/1triage-integration.json"
printf '%s\n' "Wrote ossec snippet: $WAZUH_HOME/etc/1triage-integration.snippet.xml"
printf '%s\n' "Next: merge the snippet into ossec.conf, verify it with Wazuh config validation, then restart wazuh-manager."
printf '%s\n' "The tenant token was not printed."
