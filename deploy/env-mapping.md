# CLI, environment, and secret mapping

This document describes the deployment contract implemented by the **current** `1triage` CLI. Production deployments use `serve --config`; the direct CLI arguments below remain a development fallback and do not configure providers or outbound delivery sinks.

## CLI arguments for `1triage serve`

| CLI argument | Required | Purpose |
| --- | --- | --- |
| `--config <path>` | Production | YAML runtime configuration for server, storage, bootstrap auth, providers, policy, sinks, and outbox workers. |
| `--listen <addr>` | No | Development fallback HTTP bind address. Default `127.0.0.1:8080`; containers use `0.0.0.0:8080`. |
| `--database <path>` | No | SQLite database path. Default `1triage.db`; stateful deployments use `/var/lib/1triage/1triage.db`. |
| `--public-base-url <url>` | No | Externally reachable base URL used when constructing case and verdict callback URLs. Default `http://127.0.0.1:8080`. |
| `--insecure-dev` | No | Disable API-key authentication. Never use outside local development. |

Other useful environment:

| Variable | Purpose |
| --- | --- |
| `RUST_LOG` | Standard `tracing_subscriber` filter, for example `info` or `triage_server=debug`. |

## API keys

Authentication uses per-tenant bearer API keys stored as SHA-256 hashes in SQLite. Plaintext keys use the shape `itg_<48 lowercase hex characters>`. Generate one with:

```bash
printf 'itg_%s\n' "$(openssl rand -hex 24)"
```

Configured `auth` keys are bootstrapped idempotently by `serve --config`. For direct-flag development or Helm init-container compatibility, `deploy/bootstrap_api_key.py` can perform the same minimal tenant/key insert before first startup:

```bash
python3 deploy/bootstrap_api_key.py \
  --database /var/lib/1triage/1triage.db \
  --tenant production \
  --tenant-name Production \
  --key 'itg_REPLACE_WITH_48_LOWERCASE_HEX_CHARS' \
  --scopes ingest \
  --label sentinel-prod
```

Use independent keys and scopes:

| Scope | Intended use |
| --- | --- |
| `ingest` | SIEM ingestion endpoints |
| `signals` | Threat-intel/enrichment signal submission |
| `mcp` or `read` | Case reads and MCP access |
| `admin` | Tenant/key administration; bootstrap or tightly controlled break-glass use only |

Compose-only variables in `.env.example` (`TRIAGE_INGEST_API_KEY`, `TRIAGE_ADMIN_API_KEY`, `TRIAGE_TENANT`, `TRIAGE_PUBLIC_BASE_URL`, `TRIAGE_PORT`) are consumed by the Compose/bootstrap wiring. They are **not** read by the Rust binary.

## Endpoint expectations

The current server exposes:

- `GET /healthz` — cheap process health, no auth
- `GET /readyz` — readiness response, no auth
- `GET /metrics` — minimal Prometheus metrics; keep network-restricted
- `POST /v1/ingest/generic` — bearer API key with `ingest` scope
- `POST /v1/ingest/{source}` — bearer API key with `ingest` scope
- `POST /v1/cases/{id}/verdict` — one-time case callback token in `x-1triage-callback-token` or JSON `callback_token`

The server also exposes case/admin/MCP routes; the integrations in this repository intentionally rely only on the endpoints above.

## Secret-handling rules

1. Do not commit real API keys.
2. `deploy/.env` is intentionally ignored by git; copy from `.env.example`.
3. In Kubernetes, prefer an externally managed Secret or External Secrets operator. Set `secrets.existingSecret` and leave `secrets.create=false`.
4. Rotate ingest, read/MCP, and admin keys independently.
5. Never place bearer tokens or callback tokens in URLs, query strings, labels, annotations, or logs.
6. The metrics endpoint may reveal operational metadata. Expose it only to Prometheus or an internal network policy.

## Compose quick start

```bash
cd deploy
cp .env.example .env
# Fill TRIAGE_INGEST_API_KEY and TRIAGE_ADMIN_API_KEY using the generator above.
docker compose --env-file .env up --build
```

Then test:

```bash
TOKEN="$(grep '^TRIAGE_INGEST_API_KEY=' .env | cut -d= -f2-)"
curl -fsS http://127.0.0.1:8080/healthz
curl -fsS http://127.0.0.1:8080/readyz
curl -fsS -X POST http://127.0.0.1:8080/v1/ingest/generic \
  -H "Authorization: Bearer ${TOKEN}" \
  -H 'Content-Type: application/json' \
  --data @../integrations/generic/examples/canonical-alert.json
```
