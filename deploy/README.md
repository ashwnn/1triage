# 1triage deployment artifacts

This directory contains packaging examples for the single `1triage` binary.

| Path | Purpose |
| --- | --- |
| `Dockerfile` | Static musl build into a minimal distroless runtime image |
| `docker-compose.yaml` | Local authenticated environment with SQLite volume and bootstrap job |
| `.env.example` | Placeholder Compose variables; no usable secrets |
| `bootstrap_api_key.py` | Minimal tenant/API-key bootstrap helper for the current CLI |
| `env-mapping.md` | Accurate CLI flag, API-key, endpoint, and secret-handling contract |
| `helm/1triage/` | Kubernetes Helm chart skeleton; ingress disabled by default |
| `mock/mock_server.py` | Optional reference decision/agent receiver, not required by the current CLI |
| `systemd/` | Hardened systemd unit and installation notes |

## Container image

Build from the repository root:

```bash
docker build -f deploy/Dockerfile -t 1triage:local .
```

The Dockerfile builds `triage-cli` for `x86_64-unknown-linux-musl`, strips the binary, and runs it as the distroless non-root user. It uses rustls rather than system OpenSSL and the workspace's bundled SQLite feature, which are the important prerequisites for a mostly static deployment artifact.

The production runtime interface is `serve --config`; direct CLI flags remain available for local development:

```text
1triage serve \
  --listen 0.0.0.0:8080 \
  --database /var/lib/1triage/1triage.db \
  --public-base-url https://1triage.example.test
```

## Compose development environment

```bash
cd deploy
cp .env.example .env
# Fill TRIAGE_INGEST_API_KEY and TRIAGE_ADMIN_API_KEY using:
#   printf 'itg_%s\n' "$(openssl rand -hex 24)"
docker compose --env-file .env up --build
```

The bootstrap container hashes those keys into the SQLite volume before the server starts. Compose includes a local mock decision provider and receiver. The configured provider calls `mock-server:9000/decisions`, and escalations are delivered through the durable outbox to `mock-server:9000/webhook`.

For GreyNoise Community lookups, select `enrichment.mode: live` and enable
`greynoise` in `config.compose.yaml`. For authenticated lookups, also
uncomment `api_key_env: GREYNOISE_API_KEY` and export that variable before
launching Compose. The service passes it into the container.

## Helm skeleton

Render locally:

```bash
helm template triage deploy/helm/1triage \
  --set image.repository=ghcr.io/example/1triage \
  --set image.tag=0.1.0
```

Lint:

```bash
helm lint deploy/helm/1triage
```

Production secret installation example:

```bash
kubectl create namespace 1triage
kubectl -n 1triage create secret generic triage-secrets \
  --from-literal=TRIAGE_INGEST_API_KEY='itg_REPLACE_WITH_48_LOWERCASE_HEX_CHARS' \
  --from-literal=TRIAGE_ADMIN_API_KEY='itg_REPLACE_WITH_48_LOWERCASE_HEX_CHARS'

helm upgrade --install triage deploy/helm/1triage \
  --namespace 1triage \
  --set secrets.existingSecret=triage-secrets \
  --set server.publicBaseUrl='https://1triage.example.test'
```

An init container uses `bootstrap_api_key.py` to insert SHA-256 key hashes into the SQLite PVC. Ingress is disabled by default. Enable it only after selecting an ingress controller, TLS issuer, network policy, and authentication posture.

## systemd

See `systemd/README.md`. The unit passes the current CLI flags directly and stores state under `/var/lib/1triage`.

## Implementation notes

- The Compose environment uses the local mock provider/receiver for development. Production deployments should configure OpenRouter, Azure OpenAI, Foundry, or a local decision endpoint plus real signed webhook/Grok sinks in the YAML configuration.
- Direct `serve --listen/--database` flags are a development fallback and do not configure production providers or delivery sinks.
- `bootstrap_api_key.py` is a deployment convenience, not a replacement for a first-class CLI bootstrap or admin migration command.
