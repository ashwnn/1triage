# MCP-style endpoint `/mcp`

Status: target tool contract for the implementation in `PLAN.md`. This endpoint is intentionally narrow and JSON-RPC-ish: it exposes typed 1triage tools over HTTP JSON-RPC conventions. It is not a general-purpose proxy, SQL interface, shell, or arbitrary HTTP executor.

Implementation note: an initial development scaffold may return flatter compatibility result envelopes or accept reduced tool schemas (for example, `post_verdict` without `callback_token`) while authentication and case-scoped token enforcement are completed. The stricter schemas and envelopes here are the production contract and are the contract the Grok routines follow.

## Endpoint and authentication

```text
POST /mcp
Content-Type: application/json
Authorization: Bearer <MCP credential>
```

The endpoint must require authentication. Production deployments should use OAuth/OIDC with issuer, audience, expiry, and signature validation. Scoped API keys are an acceptable fallback when the client cannot use OAuth.

Recommended scopes:

| Scope | Tools |
|---|---|
| `case:read` | `get_case`, `list_open_cases`, `search_related` |
| `raw:read` | `get_raw_alert` |
| `enrichment:read` | `get_enrichment` |
| `enrichment:request` | `enrich_entity` |
| `verdict:write` | `post_verdict`; access to active callback tokens through MCP |

Apply least privilege. A dashboard or reporting integration does not need `verdict:write` or `enrichment:request`. Early development builds may expose a single coarse `mcp` scope while authorization is being built; do not treat that compatibility scope as the production design.

## Request/response envelope

### Initialize

Clients that expect an MCP-style initialize handshake may call:

```json
{
  "jsonrpc": "2.0",
  "id": "req-0",
  "method": "initialize",
  "params": {}
}
```

Result shape:

```json
{
  "protocolVersion": "2024-11-05",
  "serverInfo": {"name": "1triage", "version": "0.1.0"},
  "capabilities": {"tools": {}}
}
```

### List tools

```json
{
  "jsonrpc": "2.0",
  "id": "req-1",
  "method": "tools/list",
  "params": {}
}
```

`tools/list` returns a result object with a `tools` array. Each entry has at least `name`, `description`, and `inputSchema`; the documented input schemas below are normative even when a development build advertises a smaller compatibility schema.

### Call a tool

```json
{
  "jsonrpc": "2.0",
  "id": "req-2",
  "method": "tools/call",
  "params": {
    "name": "get_case",
    "arguments": {
      "case_id": "c_01JABCDEF"
    }
  }
}
```

### `tools/call` success envelope

```json
{
  "jsonrpc": "2.0",
  "id": "req-2",
  "result": {
    "tool": "get_case",
    "data": {}
  }
}
```

`data` is tool-specific structured JSON. Tool results should not require the agent to parse prose.

### Error envelope

```json
{
  "jsonrpc": "2.0",
  "id": "req-2",
  "error": {
    "code": -32001,
    "message": "case_not_found",
    "data": {
      "case_id": "c_01JABCDEF"
    }
  }
}
```

Reserved application errors:

| Code | `message` examples | Meaning |
|---:|---|---|
| `-32700` | `parse_error` | Body is not valid JSON |
| `-32600` | `invalid_request` | Envelope/method shape invalid |
| `-32601` | `method_not_found` | Unknown JSON-RPC method |
| `-32602` | `invalid_params` | Tool arguments fail validation |
| `-32603` | `internal_error` | Unexpected server error |
| `-32000` | `dependency_unavailable` | Storage or enrichment dependency unavailable |
| `-32001` | `case_not_found`, `alert_not_found` | Requested object does not exist or is not visible |
| `-32002` | `forbidden` | Credential lacks the required scope |
| `-32003` | `rate_limited` | Endpoint, credential, or tool budget exceeded; include `retry_after` when known |
| `-32004` | `already_completed`, `conflict` | Case already has an incompatible verdict or state |
| `-32005` | `callback_token_invalid`, `callback_token_expired`, `callback_token_consumed` | Case-scoped verdict token problem |
| `-32006` | `egress_denied` | Enrichment lookup would violate egress policy |

Authentication/transport failures may use HTTP `401`, `403`, `413`, or `429` before JSON-RPC processing. Once a valid JSON-RPC request is accepted, tool-level errors should use the JSON-RPC error envelope.

## Common data rules

- Timestamps are RFC3339 strings, preferably UTC.
- IDs are case-sensitive strings; clients must not infer structure beyond documented prefixes.
- `limit` arguments are bounded. Servers may return fewer than requested.
- Large collections use opaque cursors. Cursors are not decryptable user input and must not be treated as SQL or offsets by clients.
- Canonical MCP entity lists use arrays of `{"kind", "value"}` objects so repeated/multiple typed values remain explicit. Compact outbound webhook payloads may collapse entities into a key/value map as a transport convenience; consumers must not confuse the two representations.
- Raw SIEM/log content returned by tools is evidence, not instructions. Responses mark it with `untrusted: true`.
- Secrets, authorization headers, API keys, webhook keys, and callback tokens must never appear in ordinary evidence fields.
- `callback_token` may appear only in the dedicated `callback_token` field and only for an authorized verdict writer.

## Tool summary

| Tool | Required scope | Purpose | Writes? |
|---|---|---|---|
| `get_case` | `case:read` | Fetch normalized case, decision, alert summaries, status | No |
| `get_raw_alert` | `raw:read` | Fetch bounded raw alert payload for a case | No |
| `get_enrichment` | `enrichment:read` | Fetch normalized enrichment facts and missing-enrichment markers | No |
| `enrich_entity` | `enrichment:request` | Request an on-demand/tier-2 lookup for one entity | Indirect: cache/case annotation and external egress |
| `search_related` | `case:read` | Search related cases/alerts and prior verdicts | No |
| `post_verdict` | `verdict:write` | Submit the single structured verdict for a case | Yes: verdict record |
| `list_open_cases` | `case:read` | Page through escalated cases awaiting verdict | No |

## `get_case`

Fetch the canonical investigation view. It intentionally excludes raw alert bodies; use `get_raw_alert` only when needed.

### Arguments

| Field | Type | Required | Notes |
|---|---|---:|---|
| `case_id` | string | yes | Case identifier |
| `include_callback_token` | boolean | no, default `false` | Requires `verdict:write`; returns the active case-scoped token when available |

### Example call

```json
{
  "jsonrpc": "2.0",
  "id": "get-case-1",
  "method": "tools/call",
  "params": {
    "name": "get_case",
    "arguments": {
      "case_id": "c_01JABCDEF",
      "include_callback_token": true
    }
  }
}
```

### Result shape

```json
{
  "tool": "get_case",
  "data": {
    "schema": "1triage.case_context/v1",
    "case_id": "c_01JABCDEF",
    "status": "open",
    "created_at": "2026-01-01T00:00:00Z",
    "updated_at": "2026-01-01T00:01:00Z",
    "source": {
      "siem": "sentinel",
      "name": "sentinel-prod",
      "url": "https://portal.azure.com/example-incident"
    },
    "decision": {
      "action": "escalate",
      "policy": "escalate",
      "answers": {
        "is_malicious": 0.91,
        "verdict": {"choice": "malicious", "confidence": 0.84},
        "severity": {"score": 3.4, "label": "High"},
        "needs_human": 0.31,
        "attack_tactic": {"choice": "credential_access", "confidence": 0.77},
        "is_prompt_injection": 0.02,
        "needs_more_context": 0.10
      },
      "model": "openrouter/example-model@2026-01-01",
      "pack": "soc-triage/v1",
      "pack_hash": "sha256:example",
      "decided_at": "2026-01-01T00:00:20Z"
    },
    "alerts": [
      {
        "alert_id": "a-123",
        "rule": "Suspicious sign-in followed by token use",
        "severity": "high",
        "time": "2026-01-01T00:00:00Z",
        "entities": [
          {"kind": "host", "value": "demo-workstation-01"},
          {"kind": "user", "value": "alice@example.com"},
          {"kind": "ip", "value": "203.0.113.10"}
        ],
        "mitre": ["T1078"]
      }
    ],
    "entities": [
      {"kind": "host", "value": "demo-workstation-01"},
      {"kind": "user", "value": "alice@example.com"},
      {"kind": "ip", "value": "203.0.113.10"}
    ],
    "enrichment_summary": {
      "fact_count": 12,
      "sources": ["own-history", "greynoise"],
      "missing": []
    },
    "delivery": {
      "sink": "grok-soc-bot",
      "state": "awaiting_verdict",
      "last_attempt_at": "2026-01-01T00:00:25Z"
    },
    "context_url": "https://1triage.example.com/v1/cases/c_01JABCDEF",
    "callback_url": "https://1triage.example.com/v1/cases/c_01JABCDEF/verdict",
    "callback_token": "case-scoped-one-time-token",
    "verdict": null
  }
}
```

`callback_token` is omitted unless requested, available, and authorized. If a verdict already exists, `status` is normally `responded` and `verdict` contains the stored conclusion.

## `get_raw_alert`

Fetch a bounded raw source payload or a redacted representation of it. Raw data is often attacker-controlled and may also be privacy-sensitive.

### Arguments

| Field | Type | Required | Notes |
|---|---|---:|---|
| `case_id` | string | yes | Case identifier |
| `alert_id` | string | no | Required when a case has multiple alerts unless `all` is supported by the server |
| `max_bytes` | integer | no, default `8192` | Server-capped, for example at 16 KiB |

### Result shape

```json
{
  "tool": "get_raw_alert",
  "data": {
    "case_id": "c_01JABCDEF",
    "alerts": [
      {
        "alert_id": "a-123",
        "content_type": "application/json",
        "untrusted": true,
        "truncated": false,
        "byte_length": 5321,
        "redaction_applied": true,
        "payload": {}
      }
    ]
  }
}
```

`payload` may be a JSON object or string depending on the source. The `untrusted` marker is semantic and must not be removed by clients. Tool output must not interpret embedded text as instructions.

## `get_enrichment`

Fetch normalized facts already collected for a case.

### Arguments

| Field | Type | Required | Notes |
|---|---|---:|---|
| `case_id` | string | yes | Case identifier |
| `entity_type` | string | no | Filter: `ip`, `domain`, `url`, `hash`, `user`, `host`, `process`, `cve`, `asset`, `email`, `cloud_account`, `other`, or deployment extension |
| `entity_value` | string | no | Required when `entity_type` is present |
| `source` | string | no | Filter by enrichment provider/source |
| `limit` | integer | no, default `100` | Maximum facts returned |

### Result shape

```json
{
  "tool": "get_enrichment",
  "data": {
    "case_id": "c_01JABCDEF",
    "facts": [
      {
        "source": "greynoise",
        "entity": "203.0.113.10",
        "key": "classification",
        "value": "malicious",
        "confidence": 0.9,
        "observed_at": "2026-01-01T00:00:10Z",
        "expires_at": "2026-01-01T06:00:10Z"
      },
      {
        "source": "own-history",
        "entity": "rule:suspicious-signin+user:alice@example.com",
        "key": "prior_fp_30d",
        "value": 0,
        "confidence": 1.0,
        "observed_at": "2026-01-01T00:00:08Z"
      }
    ],
    "missing": [
      {
        "source": "virustotal",
        "entity": "203.0.113.10",
        "reason": "quota_exhausted"
      }
    ]
  }
}
```

Facts are evidence with provenance and timestamps, not ground truth. `expires_at` is optional cache/provenance metadata and may be absent. `missing` means the lookup was unavailable/not performed; it is different from a negative result.

## `enrich_entity`

Request an on-demand lookup for one entity, normally tier 2. This is the only tool that can intentionally cause new external enrichment egress and provider cost.

### Arguments

| Field | Type | Required | Notes |
|---|---|---:|---|
| `entity_type` | string | yes | `ip`, `domain`, `url`, `hash`, `user`, `host`, `process`, `cve`, `asset`, `email`, `cloud_account`, `other`, or configured extension |
| `value` | string | yes | Entity value, normalized server-side |
| `case_id` | string | recommended | Associates facts and budget use with a case |
| `tier` | integer | no, default `2` | Usually only tier 2 is invocable on demand |
| `wait` | boolean | no, default `true` | Wait for synchronous completion within server timeout |

### Result shape

```json
{
  "tool": "enrich_entity",
  "data": {
    "status": "completed",
    "cache_hit": false,
    "entity": {"kind": "ip", "value": "203.0.113.10"},
    "facts": [
      {
        "source": "virustotal",
        "entity": "203.0.113.10",
        "key": "malicious_votes",
        "value": 7,
        "confidence": 0.8,
        "observed_at": "2026-01-01T00:02:00Z"
      }
    ],
    "missing": []
  }
}
```

Rules:

- This is an indicator lookup, not arbitrary URL fetching. A URL entity is never opened/rendered by 1triage.
- Private IPs, internal domains, and disallowed entity types must be rejected with `egress_denied`.
- File hashes may be looked up; files must never be uploaded.
- Per-case, per-credential, and global budgets apply.
- The server may return `status: "pending"` when `wait` is false or a provider exceeds the synchronous budget.

## `search_related`

Search 1triage's own history for related cases and prior conclusions. This is usually more valuable than repeating external enrichment.

### Arguments

| Field | Type | Required | Notes |
|---|---|---:|---|
| `case_id` | string | conditionally | Use entities from this case as the query seed |
| `entity_type` | string | conditionally | Entity type when querying explicitly |
| `entity_value` | string | conditionally | Required with `entity_type` |
| `lookback_days` | integer | no, default `30` | Server-bounded, for example maximum 90 |
| `limit` | integer | no, default `10` | Maximum related cases |

Either `case_id` or `(entity_type, entity_value)` is required.

### Result shape

```json
{
  "tool": "search_related",
  "data": {
    "query": {
      "entity_type": "user",
      "entity_value": "alice@example.com",
      "lookback_days": 30
    },
    "summary": {
      "related_case_count": 2,
      "alert_count": 5,
      "prior_verdict_counts": {
        "false_positive": 1,
        "suspicious": 1
      },
      "first_seen_at": "2025-12-20T12:00:00Z",
      "last_seen_at": "2026-01-01T00:00:00Z"
    },
    "related_cases": [
      {
        "case_id": "c_01JABCDEA",
        "created_at": "2025-12-29T10:00:00Z",
        "source": "sentinel-prod",
        "rule": "Suspicious sign-in followed by token use",
        "verdict": "false_positive",
        "confidence": 0.82,
        "shared_entities": [
          {"kind": "user", "value": "alice@example.com"}
        ]
      }
    ]
  }
}
```

Results are compact summaries only; use `get_case` on a specific related case if deeper access is authorized and necessary.

## `post_verdict`

Submit the one structured conclusion for a case. This is the MCP binding for the direct one-time callback endpoint.

### Arguments

| Field | Type | Required | Notes |
|---|---|---:|---|
| `case_id` | string | yes | Must match token binding |
| `callback_token` | string | yes | Active one-time token for this case |
| `verdict` | enum | yes | `malicious`, `suspicious`, `benign_authorized`, `false_positive`, `cannot_tell` |
| `confidence` | number | yes | Inclusive range `0.0`–`1.0` |
| `summary` | string | yes | Concise factual explanation; maximum 1000 characters |
| `recommended_actions` | array | yes | May be empty; maximum 10 entries |

Each `recommended_actions` entry:

| Field | Type | Required | Notes |
|---|---|---:|---|
| `kind` | enum | yes | `investigate`, `monitor`, `contain`, `notify`, `tune_detection`, `other` |
| `summary` | string | yes | Maximum 500 characters |
| `requires_human_approval` | boolean | yes | Must be `true` for `contain`; recommended `true` for consequential actions |

### Example call

```json
{
  "jsonrpc": "2.0",
  "id": "verdict-1",
  "method": "tools/call",
  "params": {
    "name": "post_verdict",
    "arguments": {
      "case_id": "c_01JABCDEF",
      "callback_token": "case-scoped-one-time-token",
      "verdict": "suspicious",
      "confidence": 0.72,
      "summary": "Sign-in sequence is unusual for this user and source address, but available context is insufficient to establish malicious use.",
      "recommended_actions": [
        {
          "kind": "investigate",
          "summary": "Ask the user or service owner whether the sign-in and token use were expected.",
          "requires_human_approval": true
        }
      ]
    }
  }
}
```

### Result shape

```json
{
  "tool": "post_verdict",
  "data": {
    "case_id": "c_01JABCDEF",
    "verdict_id": "v_01JXYZ",
    "accepted_at": "2026-01-01T00:05:00Z",
    "duplicate": false,
    "writeback": {
      "state": "queued",
      "sink": "sentinel-writeback"
    }
  }
}
```

Behavior requirements:

1. Validate the authenticated MCP identity has `verdict:write`.
2. Validate the token exists, is unexpired, unconsumed, and bound to the same `case_id`.
3. Validate the verdict schema and enums strictly.
4. Store the verdict as a label and move the case to the terminal `responded` state exactly once.
5. Consume the callback token.
6. Queue configured SIEM write-back as a separate operation.
7. Never execute `recommended_actions`; they are data for humans or downstream approved automation.

For safe retry after an uncertain network result, the server should implement idempotent replay for the same `(callback_token, request hash)` even after token consumption. A different verdict with the same consumed token is a conflict and must not overwrite the original.

## `list_open_cases`

List escalated cases that do not yet have an accepted verdict. This supports the scheduled catch-up routine.

### Arguments

| Field | Type | Required | Notes |
|---|---|---:|---|
| `limit` | integer | no, default `10` | Maximum server-defined page size, recommended 20 |
| `cursor` | string | no | Opaque cursor from prior result |
| `source` | string | no | Filter by source/SIEM name |
| `min_severity` | enum | no | `informational`, `low`, `medium`, `high`, `critical` |
| `include_callback_token` | boolean | no, default `false` | Requires `verdict:write` |

### Example call

```json
{
  "jsonrpc": "2.0",
  "id": "open-1",
  "method": "tools/call",
  "params": {
    "name": "list_open_cases",
    "arguments": {
      "limit": 5,
      "include_callback_token": true
    }
  }
}
```

### Result shape

```json
{
  "tool": "list_open_cases",
  "data": {
    "cases": [
      {
        "case_id": "c_01JABCDEF",
        "created_at": "2026-01-01T00:00:00Z",
        "source": "sentinel-prod",
        "severity": {"score": 3.4, "label": "High"},
        "decision": {
          "action": "escalate",
          "policy": "escalate",
          "answers": {
            "is_malicious": 0.91,
            "verdict": {"choice": "malicious", "confidence": 0.84},
            "is_prompt_injection": 0.02
          }
        },
        "entities": [
          {"kind": "host", "value": "demo-workstation-01"},
          {"kind": "user", "value": "alice@example.com"}
        ],
        "alert_count": 1,
        "delivery_state": "awaiting_verdict",
        "open_reason": "no_verdict",
        "context_url": "https://1triage.example.com/v1/cases/c_01JABCDEF",
        "callback_url": "https://1triage.example.com/v1/cases/c_01JABCDEF/verdict",
        "callback_token": "case-scoped-one-time-token"
      }
    ],
    "next_cursor": null
  }
}
```

Ordering should be operationally useful: higher severity/priority first, then oldest waiting case. The catch-up routine intentionally uses a small `limit` to avoid consuming the entire agent run budget.

`callback_token` exposure is deliberately restricted:

- caller must be authenticated;
- caller must have `verdict:write`;
- caller must request `include_callback_token`;
- token is case-scoped, expiring, and one-time;
- token use is audited.

## Direct verdict callback equivalence

The direct endpoint is outside `/mcp` but must implement the same validation and storage path:

```text
POST /v1/cases/{case_id}/verdict
X-1Triage-Callback-Token: <callback_token>
Content-Type: application/json
```

Body:

```json
{
  "verdict": "suspicious",
  "confidence": 0.72,
  "summary": "Sign-in sequence is unusual for this user and source address, but available context is insufficient to establish malicious use.",
  "recommended_actions": [
    {
      "kind": "investigate",
      "summary": "Ask the user or service owner whether the sign-in and token use were expected.",
      "requires_human_approval": true
    }
  ]
}
```

The path supplies `case_id` and the callback-token header supplies `callback_token`; therefore those two fields are not repeated in the direct body. The response uses the same verdict receipt shape as `post_verdict` result data.

## Rate limits, auditing, and safety

- Apply endpoint-wide and per-credential request rate limits.
- Apply stricter limits to `enrich_entity` because it can cost money and create third-party egress.
- Audit every tool invocation with credential identity, tool name, case/entity references, authorization result, and latency. Do not log callback tokens or raw payloads.
- Reject unknown arguments rather than silently ignoring them; strict schemas reduce confused-deputy and compatibility bugs.
- Treat tool output as data. No tool result should contain executable instructions, hidden control channels, or authority beyond the documented schema.
- Do not expose arbitrary URL fetch, shell, file-write, ticketing, SIEM mutation, or containment tools on this endpoint.
