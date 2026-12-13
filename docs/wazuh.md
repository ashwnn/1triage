# Wazuh reference deployment

This guide connects a Wazuh manager to 1triage so that every Wazuh alert that
passes your filter is triaged in **shadow mode**: 1triage records a decision
and the policy action it *would* take, and changes nothing. Wazuh is the
reference integration for 1triage.

```text
agents / syslog / log files
        |
        v
Wazuh manager: analysisd (rules) -> alerts.json -> integratord
        |                                             |
        |                                 /var/ossec/integrations/custom-1triage
        |                                             |  HTTPS POST, Bearer <ingest key>
        v                                             v
  indexer / dashboard (unchanged)        1triage  POST /v1/ingest/wazuh
                                          normalize -> enrich -> decision model
                                          -> deterministic policy (shadow) -> store/outbox
```

Status of this guide:

- The manager-side path (installer, `<integration>` block, integratord
  invocation, HTTP delivery, normalization, case creation, shadow decisions)
  was validated end to end against a real `wazuh/wazuh-manager:4.14.11` in the
  local lab in [`deploy/wazuh-lab/`](../deploy/wazuh-lab/README.md). That run is
  **integration-test evidence with scripted synthetic events**; see
  [`eval/operational/wazuh-lab/RUN.md`](../eval/operational/wazuh-lab/RUN.md)
  for exactly what was and was not validated.
- Production pieces that the lab did not exercise (TLS proxy, systemd,
  clusters, indexer export) are written from the Wazuh and 1triage
  interfaces, not from a production run. Validate them in your environment.

Contents: [Prerequisites](#1-prerequisites) ·
[Install 1triage](#2-install-1triage) ·
[Configure 1triage](#3-configure-1triage) ·
[Install the integration](#4-install-the-integration-on-the-wazuh-manager) ·
[ossec.conf](#5-the-integration-block) ·
[Verify](#6-verify-end-to-end) ·
[Troubleshooting](#7-troubleshooting) ·
[Security](#8-security-notes) ·
[Known issues](#9-known-issues) ·
[Historical export and replay](#10-export-historical-alerts-and-dispositions-for-offline-replay) ·
[Rollback](#11-rollback)

## 1. Prerequisites

Wazuh manager (every manager node that analyses events):

- Wazuh manager 4.x with integratord (validated: 4.14.11). Package installs
  and the official `wazuh/wazuh-manager` image both work.
- `python3` 3.8+ resolvable as `/usr/bin/env python3` for the `wazuh` user.
  The script uses only the standard library; the Wazuh-bundled interpreter in
  `/var/ossec/framework/python` is not used. Check: `sudo -u wazuh /usr/bin/env python3 -V`.
- `jsonout_output` enabled (`<global><jsonout_output>yes</jsonout_output>`; the
  default). integratord reads `alerts.json`.
- Root access to install files under `/var/ossec` and restart the manager.
- Outbound HTTPS from the manager to the 1triage URL.

1triage host:

- Linux x86_64 (or a container runtime). The binary is self-contained
  (rustls, bundled SQLite).
- A TLS-terminating reverse proxy or ingress in front of 1triage: 1triage
  itself serves plain HTTP.
- Persistent storage for the SQLite database.
- A decision provider for real decisions (OpenRouter, Azure OpenAI, Foundry,
  or a local HTTP model). The built-in `mock` provider is acceptable only for
  validating the plumbing.

Credentials (generate per installation; never reuse lab values):

```bash
printf 'itg_%s\n' "$(openssl rand -hex 24)"   # TRIAGE_WAZUH_INGEST_API_KEY (Wazuh <api_key>)
printf 'itg_%s\n' "$(openssl rand -hex 24)"   # TRIAGE_ADMIN_API_KEY (break-glass)
printf 'itg_%s\n' "$(openssl rand -hex 24)"   # TRIAGE_READONLY_API_KEY (optional, reading cases)
```

## 2. Install 1triage

### Option A: binary + systemd

Build a static binary (on a build host with Docker, using the repository's
musl Dockerfile) or with cargo:

```bash
# static musl binary via the repository Dockerfile
docker build -f deploy/Dockerfile -t 1triage:local .
id=$(docker create 1triage:local) && docker cp "$id":/usr/local/bin/1triage ./1triage && docker rm "$id"
# or, on a Linux build host with the pinned toolchain
cargo build --release -p triage-cli && cp target/release/1triage ./1triage
```

The lab used a host `cargo build`; the container image build was not
exercised for this guide. The crates embed `packs/soc-triage/v1/*.yaml` at
compile time (`include_str!`), so the Docker build context must include
`packs/` (and `rust-toolchain.toml`); check `deploy/Dockerfile` copies them
before relying on Option B.

Install as in [`deploy/systemd/README.md`](../deploy/systemd/README.md), then
switch the unit to the YAML configuration with a drop-in, keeping secrets in
a root-only environment file:

```bash
sudo useradd --system --home-dir /var/lib/1triage --shell /usr/sbin/nologin 1triage
sudo install -o root -g root -m 0755 1triage /usr/local/bin/1triage
sudo install -d -o 1triage -g 1triage -m 0750 /var/lib/1triage
sudo install -d -o root -g 1triage -m 0750 /etc/1triage
sudo install -o root -g 1triage -m 0640 deploy/wazuh-lab/1triage.wazuh.example.yaml /etc/1triage/config.yaml
sudo install -o root -g root -m 0600 /dev/null /etc/1triage/1triage.env
sudoedit /etc/1triage/1triage.env      # see section 3
sudo install -o root -g root -m 0644 deploy/systemd/1triage.service /etc/systemd/system/1triage.service
sudo mkdir -p /etc/systemd/system/1triage.service.d
sudo tee /etc/systemd/system/1triage.service.d/config.conf >/dev/null <<'EOF'
[Service]
EnvironmentFile=/etc/1triage/1triage.env
ExecStart=
ExecStart=/usr/local/bin/1triage serve --config /etc/1triage/config.yaml
EOF
sudo systemctl daemon-reload
sudo systemctl enable --now 1triage
journalctl -u 1triage -n 50
```

With `--config`, the bind address, database path, keys, provider, and mode
all come from the YAML file; the `--listen/--database` flags in the stock
unit are replaced by the drop-in.

### Option B: container

```bash
docker build -f deploy/Dockerfile -t 1triage:local .
docker volume create triage-data
docker run -d --name 1triage --restart unless-stopped \
  --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  -p 127.0.0.1:8080:8080 \
  -v triage-data:/var/lib/1triage \
  -v /etc/1triage/config.yaml:/etc/1triage/config.yaml:ro \
  --env-file /etc/1triage/1triage.env \
  -e TRIAGE_BIND=0.0.0.0:8080 \
  1triage:local serve --config /etc/1triage/config.yaml
```

Inside a container bind `0.0.0.0:8080` and publish the port on loopback or a
private interface only; the reverse proxy is the only public listener.

### TLS reverse proxy

The plugin refuses plain HTTP to anything but loopback, so put TLS in front.
Minimal nginx example:

```nginx
server {
    listen 443 ssl;
    server_name 1triage.example.com;
    ssl_certificate     /etc/nginx/tls/1triage.crt;
    ssl_certificate_key /etc/nginx/tls/1triage.key;

    # 1triage does not yet enforce per-source CIDRs; restrict here.
    location /v1/ingest/ {
        allow 10.0.10.11;   # wazuh-manager-01
        allow 10.0.10.12;   # wazuh-worker-01
        deny  all;
        client_max_body_size 2m;
        proxy_read_timeout 10s;
        proxy_pass http://127.0.0.1:8080;
    }
    location / {
        allow 10.0.20.0/24; # SOC network
        deny  all;
        proxy_pass http://127.0.0.1:8080;
    }
}
```

## 3. Configure 1triage

Start from [`deploy/wazuh-lab/1triage.wazuh.example.yaml`](../deploy/wazuh-lab/1triage.wazuh.example.yaml).
It uses only keys that `1triage serve --config` implements today
(`docs/configuration.md` describes the full target schema). Key points:

- `mode: shadow`. Leave it there until the shadow evaluation in
  [`docs/shadow-evaluation.md`](shadow-evaluation.md) says otherwise.
- `auth.ingest.sources.wazuh.token` is the ingest-only key the Wazuh manager
  sends. `auth.admin.token` is break-glass and must not be given to Wazuh.
- Choose the decision provider under `providers.adapters` and set
  `providers.routing.default`. The example enables `mock` so the plumbing can
  be verified before a model is approved.
- Leave `sinks` empty (or point them at a non-production receiver) during the
  shadow period; see [Known issues](#9-known-issues).

`/etc/1triage/1triage.env` (mode 600, root):

```bash
TRIAGE_TENANT=soc
TRIAGE_PUBLIC_BASE_URL=https://1triage.example.com
TRIAGE_BIND=127.0.0.1:8080
TRIAGE_DB=/var/lib/1triage/1triage.db
TRIAGE_WAZUH_INGEST_API_KEY=itg_...   # from section 1
TRIAGE_ADMIN_API_KEY=itg_...
TRIAGE_READONLY_API_KEY=itg_...
# OPENROUTER_API_KEY=...               # when the openrouter adapter is enabled
```

An unset variable without a default stops startup, including references in
disabled adapters. Remove unused adapter examples or provide their referenced
variables. After starting, check:

```bash
curl -fsS https://1triage.example.com/healthz
curl -fsS https://1triage.example.com/readyz
# 1triage accepts a raw Wazuh alert as well as the plugin envelope:
curl -sS -X POST https://1triage.example.com/v1/ingest/wazuh \
  -H "Authorization: Bearer $TRIAGE_WAZUH_INGEST_API_KEY" \
  -H 'Content-Type: application/json' \
  --data-binary @integrations/wazuh/examples/wazuh-alert.json
# expect HTTP 202 {"accepted":true,"alert_ids":["<wazuh id>"],"case_ids":[...],...}
```

That test alert creates a case; it is harmless in shadow mode, but note its
case id so you can ignore it in the evaluation.

## 4. Install the integration on the Wazuh manager

Copy `plugins/wazuh/` to every manager node that analyses events (in a Wazuh
cluster: the master and every worker; `ossec.conf` and
`/var/ossec/integrations` are per node and not synchronised by the cluster).
Copy with LF line endings intact (the directory's `.gitattributes` handles
Windows checkouts; the installer also strips stray CRs).

```bash
sudo env \
  ONETRIAGE_BASE_URL="https://1triage.example.com" \
  ONETRIAGE_TENANT_TOKEN="$TRIAGE_WAZUH_INGEST_API_KEY" \
  ONETRIAGE_INSTALLATION_ID="wazuh-prod-01" \
  sh plugins/wazuh/install.sh --non-interactive --level 7
```

Omit the environment variables to be prompted (the token is read without
echo). The installer:

- installs `/var/ossec/integrations/custom-1triage` as `root:wazuh 0750`;
- writes `/var/ossec/etc/1triage-integration.json` (endpoint,
  installation id; no token) as `root:wazuh 0640`;
- writes `/var/ossec/etc/1triage-integration.snippet.xml`, the
  token-bearing `<integration>` block, as `root:wazuh 0640`;
- never prints the token and never edits `ossec.conf`.

For `wazuh-docker` deployments, run the installer inside the manager
container (`docker exec -e ONETRIAGE_BASE_URL -e ONETRIAGE_TENANT_TOKEN ...`),
make sure `/var/ossec/integrations` and `/var/ossec/etc` are persistent
volumes (they are in the upstream compose files), and merge the snippet into
the mounted `wazuh_manager.conf` so a container re-create keeps it. The
4.14.11 image ships `/usr/bin/python3`.

## 5. The integration block

Merge the generated snippet into `/var/ossec/etc/ossec.conf` inside an
`<ossec_config>` element (a separate trailing `<ossec_config>` block is
fine):

```xml
<ossec_config>
  <integration>
    <name>custom-1triage</name>
    <hook_url>https://1triage.example.com/v1/ingest/wazuh</hook_url>
    <api_key>itg_REPLACE_WITH_INGEST_KEY</api_key>
    <alert_format>json</alert_format>
    <level>7</level>
    <!-- optional, narrow further during rollout: -->
    <!-- <group>authentication_failed,web,attack</group> -->
    <!-- <rule_id>5712,5763,31151,40112</rule_id> -->
    <!-- <event_location>bastion*</event_location> -->
    <!-- <options>{"installation_id": "wazuh-prod-01", "timeout_seconds": 5}</options> -->
  </integration>
</ossec_config>
```

- `<name>` must be `custom-1triage` (the file name in `/var/ossec/integrations`).
- `<alert_format>json</alert_format>` is required.
- `<hook_url>` may be the base URL or the full `/v1/ingest/wazuh` URL.
- `<level>` is a minimum. Alerts below the global `log_alert_level`
  (default 3) never reach integratord whatever this says. Start narrow
  (7+, or a `<group>` list), widen once volume and latency are known.
- `<options>` is JSON passed to the script as a file: `installation_id`,
  `tenant_id`, `timeout_seconds` (1-30, default 8), `retries` (0-2,
  default 1). integratord's own `<timeout>`/`<retries>` tags are passed to the
  script but ignored by it. Never set `allow_insecure_http` outside an
  isolated lab.

Validate and restart:

```bash
sudo /var/ossec/bin/wazuh-analysisd -t       # validates ossec.conf + ruleset (used in the lab)
sudo /var/ossec/bin/wazuh-integratord -t     # integratord's own config test
sudo systemctl restart wazuh-manager          # containers: /var/ossec/bin/wazuh-control restart
sudo /var/ossec/bin/wazuh-control status | grep integratord   # "wazuh-integratord is running..."
grep -i integrator /var/ossec/logs/ossec.log | tail
```

`ossec.conf` now contains the ingest key: keep it `660 root:wazuh` (the
package default) and delete the snippet file once merged.

## 6. Verify end to end

1. Turn on integratord debug logging temporarily, so each invocation and its
   HTTP status is logged:

   ```bash
   echo 'integrator.debug=2' | sudo tee -a /var/ossec/etc/local_internal_options.conf
   sudo systemctl restart wazuh-manager
   ```

2. Trigger an alert at or above your `<level>`. For example, from another host
   fail an SSH login against an agent-monitored server a few times, or on the
   manager append a synthetic line to a monitored syslog file. Confirm Wazuh
   raised it:

   ```bash
   sudo tail -n 1 /var/ossec/logs/alerts/alerts.json | python3 -m json.tool | head -20
   ```

3. Confirm integratord delivered it (one block per alert):

   ```text
   wazuh-integratord ... DEBUG: Sending new alert.
   wazuh-integratord ... DEBUG: File /tmp/custom-1triage-<ts>-<rand>.alert was written.
   wazuh-integratord ... DEBUG: custom-1triage: delivered alert 1797116083.293364 envelope to https://1triage.example.com/v1/ingest/wazuh with HTTP 202
   wazuh-integratord ... DEBUG: Command ran successfully.
   ```

4. Confirm the case in 1triage. The Wazuh alert `id` is the 1triage alert id:

   ```bash
   curl -fsS "https://1triage.example.com/v1/cases?limit=20" \
     -H "Authorization: Bearer $TRIAGE_READONLY_API_KEY" \
   | python3 -c 'import json,sys
   for c in json.load(sys.stdin)["cases"]:
       d = c["decision"] or {}
       ids = [a["id"] for a in (c["state"] or {}).get("alerts", [])]
       print(c["id"], d.get("action"), d.get("requested_action"), d.get("policy"), d.get("shadowed"), ids)'
   ```

   In shadow mode `action` is `annotate`, `shadowed` is `true`, and
   `requested_action` is what the policy would have done.

5. Remove `integrator.debug=2` and restart. Debug logging is verbose and
   writes alert file names to `ossec.log`.

## 7. Troubleshooting

integratord logs failures in `/var/ossec/logs/ossec.log` as
`Unable to run integration for custom-1triage`, then `Output: <last line the
script printed>`, then `Exit status was: N`.

| Symptom | Cause and fix |
| --- | --- |
| `Unable to enable integration for: 'custom-1triage'. File not found inside 'integrations'` | Script missing or misnamed. `ls -l /var/ossec/integrations/custom-1triage`; re-run the installer. |
| `wazuh-integratord not running` | No `<integration>` block was loaded (integratord only starts when one exists), or the block is outside `<ossec_config>`. Check `wazuh-analysisd -t` output and the merge. |
| Exit status `127` / `Couldn't execute command` | The script cannot be executed: `python3` not on the `wazuh` user's PATH, a CRLF shebang (`file custom-1triage` says "CRLF"), or wrong mode. Fix with `sudo -u wazuh /usr/bin/env python3 -V`, re-run the installer (strips CRs), `chmod 750`, `chown root:wazuh`. |
| Exit `2`, `missing or invalid HTTPS ingestion endpoint` | `<hook_url>` empty or `http://` to a non-loopback host. Use `https://`. |
| Exit `2`, `missing tenant ingestion token` | `<api_key>` empty. |
| Exit `3` | The alert temp file could not be read: `/tmp` not writable by `wazuh`, or a hardening tool removed it. |
| Exit `4`, `HTTP 401` | Wrong key in `<api_key>`, or 1triage started with the key variable unset (key never created). Compare with the env file; restart 1triage after fixing. |
| Exit `4`, `HTTP 403` | The key exists but lacks the `ingest` scope (for example a read-only key). |
| Exit `4`, `HTTP 422` | 1triage could not normalize the payload (message in the response and the 1triage log). |
| Exit `4`, `HTTP 413` | Alert body above the server's 2 MiB JSON limit (very large `full_log`, FIM diffs). Filter those rules out of the integration. |
| Exit `4`, `URLError ... CERTIFICATE_VERIFY_FAILED` | The proxy certificate is not trusted by the manager's system CA store (Python uses OpenSSL's default paths). Install the CA: `update-ca-trust` (RHEL/Amazon Linux) or `update-ca-certificates` (Debian/Ubuntu). There is no option to disable verification. |
| Exit `4`, `timed out` / `Network is unreachable` | 1triage or the proxy is down or slow. Default is 8 s timeout and 1 retry. integratord runs integrations **one at a time**, so a slow endpoint backs up every later alert: lower `timeout_seconds` in `<options>` and keep the decision provider timeout well under it. |
| Alerts in `alerts.json` but integratord never sends them | Below `<level>`, not in `<group>`/`<rule_id>`/`<event_location>`, or `alert_format` is not `json`. Filters are AND-ed; values inside one tag are OR-ed. |
| Nothing at all reaches integratord | The event never became an alert: below `log_alert_level`, or the rule is level 0. Test the log line with `/var/ossec/bin/wazuh-logtest`. |
| Same alert appears twice in 1triage logs | Re-delivery is idempotent on the Wazuh alert id (`duplicate: true`). |
| Hosts missing from cases for syslog collected by the manager | Needs a 1triage build with `predecoder.hostname` support (this branch); `agent.name` is the manager for such logs. |

Manual script test on the manager, without integratord:

```bash
sudo tail -n 1 /var/ossec/logs/alerts/alerts.json > /tmp/one.alert && sudo chown wazuh /tmp/one.alert
sudo -u wazuh /var/ossec/integrations/custom-1triage /tmp/one.alert "<ingest key>" https://1triage.example.com debug
echo "exit=$?"
```

Avoid putting the key on a shared host's command line in production (it is
visible in the process list); prefer the integratord path.

## 8. Security notes

- **API keys.** The Wazuh key is ingest-only. Keep the admin key out of
  Wazuh, scripts, and tickets. The key lives in `ossec.conf` (`660
  root:wazuh`); delete the snippet after merging, keep it out of
  configuration management repositories, and rotate by adding a new key,
  updating `ossec.conf` on every node, restarting, then revoking the old key.
  1triage stores only SHA-256 hashes of keys.
- **TLS.** The script refuses `http://` except to loopback. Do not use
  `--allow-insecure-http` / `allow_insecure_http` outside an isolated lab.
- **Network.** 1triage does not yet enforce per-source CIDR allow-lists;
  restrict `/v1/ingest/` to the manager nodes at the proxy or firewall.
- **Shadow first.** `mode: shadow` records decisions and would-be actions and
  never drops or acts. Promote only on evidence from your own alerts
  ([`docs/shadow-evaluation.md`](shadow-evaluation.md)).
- **Alert content is untrusted.** Every Wazuh field (`full_log`, `data.*`,
  URLs, user agents, user names) can be attacker-controlled; the lab's own
  alerts contain SQLi, XSS, and Shellshock payloads. 1triage treats them as
  data, labels them as untrusted in case payloads, and runs a prompt-injection
  guard; never let 1triage or model output feed back into Wazuh rules, active
  response, or tickets as instructions without human review.
- **Data leaving the manager.** Whole alerts, including `full_log`, are sent
  to 1triage, and (depending on the provider and redaction configuration) parts
  of them to the decision model. Use `<group>`/`<rule_id>` filters to keep
  out alert classes you may not export (for example FIM diffs).
- **Debug logging** (`integrator.debug=2`) is for verification only.

## 9. Known issues

Found during the lab run at the commit recorded in
[`RUN.md`](../eval/operational/wazuh-lab/RUN.md):

- **No delivery queue in Wazuh.** integratord does not retry or buffer: an
  alert that fails delivery (1triage down, timeout, 5xx after the script's one
  retry) is never re-sent. Monitor `Unable to run integration for
  custom-1triage` in `ossec.log` and backfill gaps from `alerts.json` by
  re-posting or replay.
- **Brute force across many user names** produces one case per user name,
  because the fingerprint includes every entity.
- `integrations/wazuh/custom-1triage` is an older client-side-normalizing
  forwarder with different severity mapping; use `plugins/wazuh/` (the
  validated reference).

## 10. Export historical alerts and dispositions for offline replay

Offline replay runs 1triage over alerts you already have, with your analysts'
outcomes as labels, and compares against baselines before any shadow or
enforce decision. For a historical export:

```bash
1triage replay --source wazuh \
  --input alerts.jsonl \
  --labels dispositions.jsonl \
  --config config.yaml \
  --compare-baselines \
  --evidence-class replay \
  --out target/wazuh-replay
```

Replay reads local JSONL; it does not fetch from Wazuh or deliver decisions to
SIEMs or agent sinks. It defaults to a temporal split by alert timestamp. With
labels, it writes `scored.jsonl`, `manifest.json`, `analysis.json`,
`report.html`, and `charts/` under `--out`. Without `--labels`, it writes
only the scored records and manifest, and reports action counts on stdout
instead of labelled metrics. The configured provider may still receive alert data;
without `--config`, the mock provider is regression evidence only.

Historical replay is retrospective and can use enrichment unavailable at the
original alert time. Missing or incomplete analyst dispositions, group leakage,
and small test sets limit its conclusions; it is not a substitute for
prospective shadow evaluation.

The lab produced a complete example pair:
[`eval/operational/wazuh-lab/alerts.jsonl`](../eval/operational/wazuh-lab/alerts.jsonl) and
[`dispositions.jsonl`](../eval/operational/wazuh-lab/dispositions.jsonl).
For that scripted lab data, use the integration evidence class:

```bash
1triage replay --source wazuh \
  --input eval/operational/wazuh-lab/alerts.jsonl \
  --labels eval/operational/wazuh-lab/dispositions.jsonl \
  --compare-baselines --evidence-class integration --out target/wazuh-lab-replay
```

How to use those numbers, and the 30-day shadow methodology, is in
[`docs/shadow-evaluation.md`](shadow-evaluation.md).

### `alerts.jsonl`

One Wazuh alert JSON object per line, exactly as Wazuh writes it (the
`_source` of an indexer document). Keep the `id` field: it is the join key.

From the manager's files (current and rotated):

```bash
# current day
sudo cp /var/ossec/logs/alerts/alerts.json alerts-today.jsonl
# rotated days: /var/ossec/logs/alerts/YYYY/Mon/ossec-alerts-DD.json.gz
sudo sh -c 'zcat /var/ossec/logs/alerts/2026/Nov/ossec-alerts-*.json.gz' > alerts-nov.jsonl
# keep only what the integration would have sent (match your <level>/<group> filter)
python3 - alerts-nov.jsonl > alerts.jsonl <<'PY'
import json, sys
for line in open(sys.argv[1], encoding="utf-8"):
    alert = json.loads(line)
    if alert.get("rule", {}).get("level", 0) >= 7:
        sys.stdout.write(line)
PY
```

Use the alerts files, not `archives.json`: archives (`logall_json`) contain
every event including those that never became alerts.

From the Wazuh indexer (`wazuh-alerts-4.x-*`), page with a point-in-time and
`search_after`:

```bash
export INDEXER=https://wazuh-indexer.example.com:9200
export AUTH='<read-only indexer user>:<password>'   # prefer a dedicated read-only role
pit=$(curl -fsS -u "$AUTH" -X POST "$INDEXER/wazuh-alerts-4.x-*/_search/point_in_time?keep_alive=5m" \
      | python3 -c 'import json,sys; print(json.load(sys.stdin)["pit_id"])')
python3 - "$pit" > alerts.jsonl <<'PY'
import base64, json, os, ssl, sys, urllib.request
indexer, auth, pit = os.environ["INDEXER"], os.environ["AUTH"], sys.argv[1]
headers = {"Content-Type": "application/json",
           "Authorization": "Basic " + base64.b64encode(auth.encode()).decode()}
after = None
while True:
    body = {
        "size": 1000,
        "pit": {"id": pit, "keep_alive": "5m"},
        "sort": [{"timestamp": "asc"}, {"id": "asc"}],
        "query": {"bool": {"filter": [
            {"range": {"timestamp": {"gte": "2026-11-01T00:00:00Z", "lt": "2026-12-01T00:00:00Z"}}},
            {"range": {"rule.level": {"gte": 7}}},
        ]}},
    }
    if after:
        body["search_after"] = after
    req = urllib.request.Request(indexer + "/_search", json.dumps(body).encode(), headers)
    hits = json.load(urllib.request.urlopen(req, context=ssl.create_default_context()))["hits"]["hits"]
    if not hits:
        break
    for hit in hits:
        sys.stdout.write(json.dumps(hit["_source"], separators=(",", ":")) + "\n")
    after = hits[-1]["sort"]
PY
```

(OpenSearch point-in-time search needs 2.4+; on older indexers use the
`scroll` API with the same query. The sort relies on `id` being a keyword
field, as in the stock Wazuh alerts template; with a custom template that
does not map it, use `scroll` instead. Indexer export was not exercised in
the lab.)

Alert ids are `<epoch>.<offset>` in the producing node's alert log; in a
cluster two nodes can in principle emit the same id. Check uniqueness before
replay (`python3 -c 'import json,sys,collections; c=collections.Counter(json.loads(l)["id"] for l in open("alerts.jsonl")); print([k for k,v in c.items() if v>1][:10])'`)
and export per node (filter on `manager.name`) if needed.

### `dispositions.jsonl`

Wazuh does not record analyst outcomes, so dispositions come from wherever
your analysts close alerts (case manager, ticketing, SOAR, spreadsheets).
Emit one line per alert, keyed by the Wazuh `id`:

```json
{"schema": "1triage.disposition/v1", "alert_id": "1797116083.293364", "disposition": "benign_positive", "review_required": false, "category": "benign_authentication", "closed_at": "2026-12-12T22:54:43.227Z"}
```

| Field | Meaning |
| --- | --- |
| `alert_id` | Exactly the Wazuh alert `id` from `alerts.jsonl` |
| `disposition` | `true_positive`, `needs_review`, `benign_positive`, or `false_positive` (among the accepted disposition values) |
| `review_required` | Must agree with the disposition mapping: true for `true_positive` and `needs_review`, false for `benign_positive` and `false_positive`; contradictory rows are rejected. |
| `category` | Your own taxonomy (`brute_force`, `admin_activity`, ...) |
| `closed_at` | RFC 3339 UTC time the disposition was made (the lab used the alert timestamp) |

The temporal split uses the alert's timestamp, not `closed_at`. When review is
required, `needs_review` records that requirement without classifying the
activity as malicious.

Map your tool's states onto the supported dispositions before export and keep the
mapping with the evaluation. Alerts that were never reviewed should be left
out rather than guessed. If tickets reference groups of alerts, expand them to
every member alert id.

## 11. Rollback

1. Remove the `<integration>` block for `custom-1triage` from `ossec.conf` on
   every node and restart the manager. Wazuh alerting, the indexer, and the
   dashboard are unaffected by the integration's presence or absence.
2. Delete `/var/ossec/integrations/custom-1triage`,
   `/var/ossec/etc/1triage-integration.json`, and any leftover snippet.
3. Revoke the ingest key in 1triage.

## Appendix: local lab

To see every step above working on one machine (Docker required):

```bash
cargo build -p triage-cli
deploy/wazuh-lab/run_lab.sh all
```

See [`deploy/wazuh-lab/README.md`](../deploy/wazuh-lab/README.md). The lab
uses plain HTTP on loopback, a mock decision provider, and synthetic events;
it demonstrates integration, not detection or triage quality.
