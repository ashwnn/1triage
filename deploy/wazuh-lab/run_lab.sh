#!/usr/bin/env bash
# Orchestrates the local Wazuh -> 1triage integration-test lab.
#
#   deploy/wazuh-lab/run_lab.sh up       # tokens, 1triage on host, manager, plugin install
#   deploy/wazuh-lab/run_lab.sh run      # generate synthetic events, wait for delivery
#   deploy/wazuh-lab/run_lab.sh export   # copy alerts/logs out, write eval/operational/wazuh-lab
#   deploy/wazuh-lab/run_lab.sh down     # stop 1triage, remove the lab container (image kept)
#   deploy/wazuh-lab/run_lab.sh all      # up + run + export + down
#
# Works from Git Bash on Windows (Docker Desktop) and from bash on Linux/macOS.
# Requirements: docker (compose v2), python3 (or `python`), openssl or python
# for token generation, and a built 1triage binary (cargo build -p triage-cli).
#
# Secrets: the ingest and admin tokens are generated fresh per `up`, kept only
# in deploy/wazuh-lab/runtime/ (git-ignored, mode 600) and in the container's
# ossec.conf / snippet. They are lab-only and die with the container.
set -euo pipefail

# Git Bash on Windows rewrites /var/... arguments into C:/Program Files/Git/...
# paths; docker exec arguments must reach the Linux container untouched.
export MSYS_NO_PATHCONV=1
export MSYS2_ARG_CONV_EXCL='*'

LAB_DIR=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$LAB_DIR/../.." && pwd)
RUNTIME="$LAB_DIR/runtime"
CONTAINER=1triage-wazuh-lab-manager
TRIAGE_PORT=${TRIAGE_LAB_PORT:-18080}
# Docker Desktop forwards host.docker.internal to the host loopback, so
# 127.0.0.1 works there. On Linux Docker Engine set TRIAGE_LAB_BIND_ADDR to the
# docker0 bridge address (for example 172.17.0.1); never 0.0.0.0.
BIND_ADDR=${TRIAGE_LAB_BIND_ADDR:-127.0.0.1}
TRIAGE_URL="http://${BIND_ADDR}:${TRIAGE_PORT}"
# URL the manager container uses to reach 1triage on the Docker host.
HOOK_URL=${TRIAGE_LAB_HOOK_URL:-http://host.docker.internal:${TRIAGE_PORT}}
# Relative to the repository root (keep it relative: a native Windows python
# would misread an absolute /c/... path).
EVIDENCE_DIR=${EVIDENCE_DIR:-eval/operational/wazuh-lab}
# Run compose from the lab directory: with MSYS_NO_PATHCONV set, Git Bash
# would hand docker an untranslated /c/... path for -f.
compose() { (cd "$LAB_DIR" && docker compose -f docker-compose.yaml "$@"); }

if [ -n "${TRIAGE_BIN:-}" ]; then
    BIN=$TRIAGE_BIN
elif [ -x "$REPO/target/debug/1triage.exe" ]; then
    BIN="$REPO/target/debug/1triage.exe"
else
    BIN="$REPO/target/debug/1triage"
fi

PY=${PYTHON:-python3}
if ! "$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' >/dev/null 2>&1; then
    PY=python
fi

log() { printf '[wazuh-lab] %s\n' "$*" >&2; }

random_token() {
    "$PY" -c 'import secrets; print("itg_" + secrets.token_hex(24))'
}

wait_for() {
    # wait_for <seconds> <command...>
    local deadline=$(( $(date +%s) + $1 )); shift
    until "$@" >/dev/null 2>&1; do
        if [ "$(date +%s)" -ge "$deadline" ]; then
            return 1
        fi
        sleep 2
    done
}

start_triage() {
    stop_triage
    [ -x "$BIN" ] || { log "1triage binary not found at $BIN; run: cargo build -p triage-cli"; exit 1; }
    mkdir -p "$RUNTIME"
    chmod 700 "$RUNTIME" 2>/dev/null || true
    umask 077
    random_token >"$RUNTIME/ingest.token"
    random_token >"$RUNTIME/admin.token"
    rm -f "$RUNTIME"/1triage-lab.db "$RUNTIME"/1triage-lab.db-*
    log "starting 1triage on $TRIAGE_URL (shadow mode, mock provider)"
    (
        cd "$REPO"
        TRIAGE_LAB_INGEST_TOKEN=$(cat "$RUNTIME/ingest.token") \
        TRIAGE_LAB_ADMIN_TOKEN=$(cat "$RUNTIME/admin.token") \
        TRIAGE_LAB_BIND="${BIND_ADDR}:${TRIAGE_PORT}" \
        TRIAGE_LAB_DB="deploy/wazuh-lab/runtime/1triage-lab.db" \
        RUST_LOG=${RUST_LOG:-info} \
            nohup "$BIN" serve --config deploy/wazuh-lab/1triage.lab.yaml \
            >"$RUNTIME/1triage.log" 2>&1 &
        echo $! >"$RUNTIME/1triage.pid"
    )
    wait_for 60 curl -fsS "$TRIAGE_URL/healthz" || { log "1triage did not become healthy"; tail -n 50 "$RUNTIME/1triage.log" >&2; exit 1; }
    log "1triage healthy"
}

stop_triage() {
    if [ -f "$RUNTIME/1triage.pid" ]; then
        local pid
        pid=$(cat "$RUNTIME/1triage.pid")
        kill "$pid" 2>/dev/null || true
        rm -f "$RUNTIME/1triage.pid"
        log "stopped 1triage (pid $pid)"
    fi
    sleep 1
    if curl -fsS -m 2 "$TRIAGE_URL/healthz" >/dev/null 2>&1; then
        log "WARNING: something still answers on $TRIAGE_URL; stop it manually"
    fi
}

manager_status() {
    # Capture first: `docker exec ... | grep -q` fails under pipefail when
    # grep exits early and docker exec gets SIGPIPE.
    docker exec "$CONTAINER" /var/ossec/bin/wazuh-control status 2>/dev/null || true
}

manager_ready() {
    case "$(manager_status)" in
        *"wazuh-analysisd is running"*) return 0 ;;
        *) return 1 ;;
    esac
}

integratord_ready() {
    case "$(manager_status)" in
        *"wazuh-integratord is running"*) return 0 ;;
        *) return 1 ;;
    esac
}

cmd_up() {
    start_triage
    log "starting Wazuh manager container"
    compose up -d
    wait_for 240 manager_ready || { log "manager did not start"; docker logs --tail 80 "$CONTAINER" 2>&1 | grep -v filebeat >&2 || true; exit 1; }
    log "manager running: $(docker exec "$CONTAINER" /var/ossec/bin/wazuh-control info -v)"
    docker exec "$CONTAINER" curl -fsS -m 5 "$HOOK_URL/healthz" >/dev/null \
        || { log "container cannot reach 1triage at $HOOK_URL"; exit 1; }

    log "installing the custom-1triage integration with plugins/wazuh/install.sh"
    ONETRIAGE_BASE_URL="$HOOK_URL" \
    ONETRIAGE_TENANT_TOKEN=$(cat "$RUNTIME/ingest.token") \
    ONETRIAGE_INSTALLATION_ID=wazuh-lab-01 \
        docker exec -e ONETRIAGE_BASE_URL -e ONETRIAGE_TENANT_TOKEN -e ONETRIAGE_INSTALLATION_ID \
        "$CONTAINER" sh /lab/plugin/install.sh --non-interactive --level 3 --allow-insecure-http

    log "merging lab log sources + integration block into ossec.conf and restarting"
    docker exec "$CONTAINER" sh /lab/scripts/configure_manager.sh
    wait_for 120 manager_ready || { log "manager did not restart"; exit 1; }
    wait_for 60 integratord_ready \
        || { log "wazuh-integratord is not running; check ossec.log"; exit 1; }
    log "lab is up"
}

container_size() {
    docker exec "$CONTAINER" sh -c "stat -c %s '$1' 2>/dev/null || echo 0"
}

integrations_finished() {
    docker exec "$CONTAINER" sh -c         "grep -c -E 'Command ran successfully|Unable to run integration|Couldn.t execute|exited abnormally' /var/ossec/logs/ossec.log || true"
}

cmd_run() {
    mkdir -p "$RUNTIME"
    local alerts_offset ossec_offset started_at
    alerts_offset=$(container_size /var/ossec/logs/alerts/alerts.json)
    ossec_offset=$(container_size /var/ossec/logs/ossec.log)
    started_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    printf '{"alerts_offset": %s, "ossec_log_offset": %s, "started_at": "%s"}\n' \
        "$alerts_offset" "$ossec_offset" "$started_at" >"$RUNTIME/run-marker.json"
    docker exec "$CONTAINER" rm -f /var/log/1triage-lab/events.runtime.jsonl
    log "generating synthetic events (seed 1337)"
    docker exec "$CONTAINER" python3 /lab/generate_events.py \
        --log-dir /var/log/1triage-lab \
        --manifest /var/log/1triage-lab/events.runtime.jsonl

    # integratord processes alerts sequentially; wait until both the alert
    # stream and the integratord log stop growing.
    log "waiting for analysisd/integratord to drain"
    local last="" stable=0 deadline=$(( $(date +%s) + ${DRAIN_TIMEOUT:-300} ))
    while [ "$(date +%s)" -lt "$deadline" ]; do
        local now
        # ossec.log alone never settles: integratord debug logs a poll line
        # every second. Count finished invocations instead.
        now="$(container_size /var/ossec/logs/alerts/alerts.json):$(integrations_finished)"
        if [ "$now" = "$last" ]; then
            stable=$((stable + 1))
            [ "$stable" -ge 5 ] && break
        else
            stable=0
            last=$now
        fi
        sleep 3
    done
    log "drained (alerts.json bytes:finished integratord invocations = $last)"
}

cmd_export() {
    mkdir -p "$RUNTIME" "$REPO/$EVIDENCE_DIR"
    [ -f "$RUNTIME/run-marker.json" ] || { log "no run marker; run '$0 run' first"; exit 1; }
    local alerts_offset ossec_offset
    # Relative paths: a native Windows python cannot open /c/... paths and
    # MSYS path conversion is disabled above.
    alerts_offset=$(cd "$RUNTIME" && "$PY" -c 'import json; print(json.load(open("run-marker.json"))["alerts_offset"])')
    ossec_offset=$(cd "$RUNTIME" && "$PY" -c 'import json; print(json.load(open("run-marker.json"))["ossec_log_offset"])')
    docker exec "$CONTAINER" tail -c +$((alerts_offset + 1)) /var/ossec/logs/alerts/alerts.json >"$RUNTIME/alerts.run.json"
    docker exec "$CONTAINER" tail -c +$((ossec_offset + 1)) /var/ossec/logs/ossec.log >"$RUNTIME/ossec.run.log"
    docker exec "$CONTAINER" cat /var/log/1triage-lab/events.runtime.jsonl >"$RUNTIME/events.runtime.jsonl"
    docker exec "$CONTAINER" /var/ossec/bin/wazuh-control info -v >"$RUNTIME/wazuh-version.txt"
    docker exec "$CONTAINER" sh -c \
        'sed "s#<api_key>[^<]*</api_key>#<api_key>REDACTED</api_key>#" /var/ossec/etc/ossec.conf' \
        | sed -n '/BEGIN 1triage lab/,/END 1triage lab/p' >"$RUNTIME/ossec.lab-section.redacted.xml"
    (
        cd "$REPO"
        "$PY" deploy/wazuh-lab/export_evidence.py \
            --alerts deploy/wazuh-lab/runtime/alerts.run.json \
            --events deploy/wazuh-lab/runtime/events.runtime.jsonl \
            --ossec-log deploy/wazuh-lab/runtime/ossec.run.log \
            --database deploy/wazuh-lab/runtime/1triage-lab.db \
            --triage-url "$TRIAGE_URL" \
            --admin-token-file deploy/wazuh-lab/runtime/admin.token \
            --ingest-token-file deploy/wazuh-lab/runtime/ingest.token \
            --out "$EVIDENCE_DIR"
    )
    cp "$RUNTIME/ossec.lab-section.redacted.xml" "$REPO/$EVIDENCE_DIR/ossec.lab-section.redacted.xml"
    log "evidence written to $EVIDENCE_DIR"
}

cmd_down() {
    stop_triage
    compose down --volumes --remove-orphans || true
    log "lab container removed (image kept)"
}

case "${1:-}" in
    up) cmd_up ;;
    run) cmd_run ;;
    export) cmd_export ;;
    down) cmd_down ;;
    all)
        trap cmd_down EXIT
        cmd_up
        cmd_run
        cmd_export
        ;;
    *)
        sed -n '2,10p' "$0" >&2
        exit 2
        ;;
esac
