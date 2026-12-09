# Splunk / Splunk Enterprise Security integration

`TA-1triage` is a Splunk-style technical add-on skeleton. It provides a custom alert action that posts result rows to:

```http
POST /v1/ingest/splunk
Authorization: Bearer <1triage-ingest-token>
Content-Type: application/json
```

It also provides a HEC write-back helper for decision and verdict events.

> Splunk's built-in webhook alert action is not used as the primary path because it does not provide configurable bearer authentication headers. The custom alert action in this TA does.

## Contents

| Path | Purpose |
| --- | --- |
| `TA-1triage/default/app.conf` | Splunk app metadata |
| `TA-1triage/default/alert_actions.conf` | Custom alert action definition and safe defaults |
| `TA-1triage/README/alert_actions.conf.spec` | Parameter specification |
| `TA-1triage/default/data/ui/alerts/1triage.html` | Alert action UI form |
| `TA-1triage/bin/1triage_alert_action.py` | Modular alert action implementation |
| `TA-1triage/bin/ta_1triage_writeback_hec.py` | HEC write-back helper |
| `TA-1triage/metadata/default.meta` | App permissions/export metadata |
| `examples/savedsearches.conf.example` | Example saved-search wiring |
| `examples/writeback.example.json` | Example write-back envelope |

## Install the TA

1. Package or copy the app directory:

   ```bash
   tar -C integrations/splunk -czf /tmp/TA-1triage.tar.gz TA-1triage
   ```

2. Install on the search head that runs the alerts:

   ```bash
   "$SPLUNK_HOME/bin/splunk" install app /tmp/TA-1triage.tar.gz -auth '<splunk-admin-user>:<splunk-admin-password>'
   ```

   For Splunk Cloud, install through the app-management workflow appropriate to your cloud tier and vetting requirements. Custom alert actions may be restricted in some managed environments.

3. Create the token file without committing or printing the secret:

   ```bash
   sudo install -o splunk -g splunk -m 0600 /dev/null \
     "$SPLUNK_HOME/etc/apps/TA-1triage/local/1triage_token"
   read -rs TRIAGE_TOKEN
   printf '%s' "$TRIAGE_TOKEN" | sudo tee "$SPLUNK_HOME/etc/apps/TA-1triage/local/1triage_token" >/dev/null
   unset TRIAGE_TOKEN
   ```

   The file must contain only the token, not `Authorization:` or `Bearer`.

4. Restart Splunk or reload the app as required by your deployment.

5. Verify 1triage reachability from the search head:

   ```bash
   curl -fsS https://1triage.example.test/healthz
   curl -fsS https://1triage.example.test/readyz
   ```

## Configure an alert

Use the UI action **Send to 1triage**, or copy the action settings from `examples/savedsearches.conf.example`:

```conf
actions = 1triage
action.1triage = 1
action.1triage.param.triage_base_url = https://1triage.example.test
action.1triage.param.max_events = 25
action.1triage.param.timeout_seconds = 8
action.1triage.param.retries = 2
action.1triage.param.verify_tls = true
```

`triage_base_url` may be either the service base URL or the full `/v1/ingest/splunk` endpoint. The action reads alert results from Splunk's modular alert payload (`result` or `results_file`) and posts at most `max_events` rows per invocation.

The script maps common Splunk and ES notable fields into `1triage.ingest/v1`:

| Splunk field examples | 1triage field |
| --- | --- |
| `event_id`, `notable_event_id`, `_cd` | `external_id` |
| `_time`, `time`, `timestamp` | `occurred_at` |
| `rule_name`, `rule_title`, `signature` | `title` and `rule.name` |
| `severity`, `urgency`, `priority` | normalized `severity` |
| `host`, `dest`, `user`, `src`, hashes, process and file fields | `entities` |
| complete result row plus SID/search metadata | `raw` |

## HEC write-back

`ta_1triage_writeback_hec.py` writes `1triage.writeback/v1` as a JSON event to Splunk HEC. Dry run:

```bash
python3 integrations/splunk/TA-1triage/bin/ta_1triage_writeback_hec.py \
  --input integrations/splunk/examples/writeback.example.json \
  --hec-url https://splunk-hec.example.test:8088 \
  --index security \
  --dry-run
```

Send:

```bash
export SPLUNK_HEC_TOKEN='<hec-token>'
python3 integrations/splunk/TA-1triage/bin/ta_1triage_writeback_hec.py \
  --input integrations/splunk/examples/writeback.example.json \
  --hec-url https://splunk-hec.example.test:8088 \
  --index security
```

The emitted event uses:

```json
{
  "time": 1768478100.0,
  "host": "1triage",
  "source": "1triage-writeback",
  "sourcetype": "1triage:writeback",
  "index": "security",
  "event": {
    "schema": "1triage.writeback/v1",
    "writeback_id": "<stable-digest>",
    "case_id": "c_example123",
    "decision": {"action": "escalate"},
    "verdict": {"verdict": "malicious"}
  }
}
```

HEC does not provide event-level idempotency keys. The helper embeds a stable `writeback_id`; searches and downstream consumers should deduplicate on it.

Optional environment variables: `SPLUNK_HEC_INDEX`, `SPLUNK_HEC_HOST`, `SPLUNK_HEC_SOURCE`, `SPLUNK_HEC_SOURCETYPE`, `SPLUNK_HEC_TIMEOUT_SECONDS`, `SPLUNK_HEC_RETRIES`, `SPLUNK_HEC_CA_BUNDLE`, and `SPLUNK_HEC_VERIFY_TLS`.

## Validation notes

- This is a TA-style skeleton, not a Splunkbase-vetted package. Run app-inspect or your organization's vetting process before production distribution.
- Tested shape target: Splunk Enterprise 9.x custom alert actions with `payload_format = json`. Splunk invokes `.py` commands with its bundled Python interpreter. The script uses only the standard library.
- Splunk result-file encoding and multivalue field serialization vary by version and alert type. The script handles plain or gzip CSV files and splits multivalue strings on newlines or `|`; validate with one real saved search.
- Splunk Cloud custom alert actions and outbound network access are policy-dependent. Confirm that the search head or cloud stack can reach 1triage before relying on this path.
- HEC requires the product-native `Authorization: Splunk <token>` scheme. All traffic **to 1triage** uses `Authorization: Bearer`; the HEC exception is isolated to `ta_1triage_writeback_hec.py`.
- Updating Enterprise Security notable status or comments is separate from writing HEC events and uses version-specific ES/phantom/KV-store APIs. This integration intentionally uses the portable HEC annotation path; add a notable-update adapter only after validating your exact ES version.
