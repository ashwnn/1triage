[triage_alert]
param.base_url = <string>
* Hosted 1triage base URL (for example https://1triage.example.com) or full /v1/ingest/splunk endpoint.
* Required unless ONETRIAGE_BASE_URL is present in the alert action environment.

param.tenant_token = <string>
* Per-tenant bearer token for the hosted 1triage ingestion API.
* Required unless ONETRIAGE_TENANT_TOKEN is present in the alert action environment.
* This is a secret. Restrict access to savedsearches.conf/alert action configuration and never commit a populated value.

param.installation_id = <string>
* Optional stable identifier for this Splunk installation or customer tenant.

param.max_rows = <integer>
* Maximum number of CSV result rows to include in the single batched ingestion payload.
* The script always posts one request per alert action invocation; additional rows are counted and marked truncated.
* Default: 500. The script clamps values to 1-5000.

param.timeout_seconds = <number>
* HTTP timeout in seconds. Default: 10. The script clamps values to 1-30.

param.retries = <integer>
* Small retry count for HTTP 429/5xx and transient network errors. Default: 1. The script clamps values to 0-2.
