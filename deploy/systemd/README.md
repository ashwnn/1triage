# systemd installation example

This unit assumes a Linux host with a static `1triage` binary, a dedicated service account, and SQLite state under `/var/lib/1triage`.

```bash
sudo useradd --system --home-dir /var/lib/1triage --shell /usr/sbin/nologin 1triage
sudo install -o root -g root -m 0755 1triage /usr/local/bin/1triage
sudo install -d -o 1triage -g 1triage -m 0750 /var/lib/1triage
sudo install -o root -g root -m 0644 1triage.service /etc/systemd/system/1triage.service
```

Edit `/etc/systemd/system/1triage.service` and replace `https://1triage.example.test` in `--public-base-url` with the externally reachable base URL.

Generate independent API keys and bootstrap them before first startup. The helper stores only SHA-256 hashes:

```bash
INGEST_KEY="itg_$(openssl rand -hex 24)"
ADMIN_KEY="itg_$(openssl rand -hex 24)"

sudo -u 1triage python3 ../bootstrap_api_key.py \
  --database /var/lib/1triage/1triage.db \
  --tenant production --tenant-name Production \
  --key "$INGEST_KEY" --scopes ingest --label siem-prod

sudo -u 1triage python3 ../bootstrap_api_key.py \
  --database /var/lib/1triage/1triage.db \
  --tenant production --tenant-name Production \
  --key "$ADMIN_KEY" --scopes admin --label break-glass-admin
```

Store the plaintext keys in your secret manager. Do not place them in the unit file.

Then:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now 1triage
systemctl status 1triage
curl -fsS http://127.0.0.1:8080/healthz
curl -fsS http://127.0.0.1:8080/readyz
```

Validate after editing:

```bash
systemd-analyze verify /etc/systemd/system/1triage.service
journalctl -u 1triage -f
```

`RUST_LOG` may be adjusted in the unit's `Environment=` line. The current Rust binary does not read a YAML config file or `TRIAGE_*` service variables.
