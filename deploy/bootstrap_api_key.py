#!/usr/bin/env python3
"""Bootstrap a scoped 1triage API key into the server's SQLite database.

The current 1triage CLI intentionally has no bootstrap subcommand. This helper
performs the minimal tenant/api_keys inserts needed before first startup; the
server's own migration creates or completes the remaining schema. Only the
SHA-256 hash of the key is stored.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path

TENANTS_SQL = """
CREATE TABLE IF NOT EXISTS tenants (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    created_at TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1
)
"""

API_KEYS_SQL = """
CREATE TABLE IF NOT EXISTS api_keys (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    key_hash TEXT NOT NULL UNIQUE,
    scopes TEXT NOT NULL,
    label TEXT,
    created_at TEXT NOT NULL,
    revoked_at TEXT
)
"""


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", required=True, help="SQLite database path")
    parser.add_argument("--tenant", required=True, help="Tenant ID")
    parser.add_argument("--tenant-name", help="Display name; defaults to tenant ID")
    parser.add_argument("--key", required=True, help="Plaintext API key to hash; use itg_<48 hex chars>")
    parser.add_argument("--scopes", required=True, help="Comma-separated scopes such as ingest or admin")
    parser.add_argument("--label", help="Operator label")
    args = parser.parse_args()

    scopes = [item.strip() for item in args.scopes.split(",") if item.strip()]
    if not scopes:
        parser.error("at least one scope is required")
    if not re.fullmatch(r"itg_[0-9a-f]{48}", args.key):
        parser.error("key must be itg_ followed by 48 lowercase hex characters (openssl rand -hex 24)")

    database = Path(args.database)
    database.parent.mkdir(parents=True, exist_ok=True)
    key_hash = hashlib.sha256(args.key.encode("utf-8")).hexdigest()
    now = utc_now()
    key_id = "k_" + uuid.uuid4().hex

    conn = sqlite3.connect(database)
    try:
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA busy_timeout = 5000")
        conn.execute(TENANTS_SQL)
        conn.execute(API_KEYS_SQL)
        conn.execute(
            "INSERT OR IGNORE INTO tenants (id, name, created_at, active) VALUES (?, ?, ?, 1)",
            (args.tenant, args.tenant_name or args.tenant, now),
        )
        cursor = conn.execute(
            "INSERT OR IGNORE INTO api_keys (id, tenant_id, key_hash, scopes, label, created_at, revoked_at)"
            " VALUES (?, ?, ?, ?, ?, ?, NULL)",
            (key_id, args.tenant, key_hash, ",".join(scopes), args.label, now),
        )
        conn.commit()
        created = cursor.rowcount == 1
    finally:
        conn.close()

    print(json.dumps({"ok": True, "tenant": args.tenant, "scopes": scopes, "created": created, "key_id": key_id if created else None}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
