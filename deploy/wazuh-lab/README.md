# Local Wazuh manager lab (integration testing)

A reproducible, single-machine lab that runs the **real** Wazuh manager
(analysisd rule engine, logcollector, integratord) from the official
`wazuh/wazuh-manager` image, installs `plugins/wazuh` with its own installer,
and forwards the alerts produced from **scripted synthetic log lines** to a
1triage instance on the Docker host.

Evidence produced here is integration-test evidence: the Wazuh components are
real, the events are synthetic and their ground truth is known by
construction. It is not operational evidence about real traffic or about
decision quality (the lab uses the built-in mock decision provider).

The deployment guide for a real manager is [`docs/wazuh.md`](../../docs/wazuh.md).

## Files

| Path | Purpose |
| --- | --- |
| `docker-compose.yaml` | One `wazuh/wazuh-manager:4.14.11` container, no published ports, `host.docker.internal` mapped to the host |
| `1triage.lab.yaml` | Lab 1triage config: shadow mode, mock provider, loopback bind, `${ENV}` token placeholders |
| `1triage.wazuh.example.yaml` | Starting point for a real deployment (shadow mode) |
| `config/lab-ossec.conf` | `<localfile>` blocks for `/var/log/1triage-lab/{auth,access}.log` |
| `config/local_internal_options.lab.conf` | `integrator.debug=2` so every integratord invocation is logged |
| `scripts/configure_manager.sh` | Runs in the container: disables self-monitoring modules, merges the lab log sources and the installer-generated `<integration>` snippet, validates, restarts |
| `generate_events.py` | Seeded (1337) generator for 170 synthetic sshd/sudo/web events across 18 scenarios with known dispositions |
| `events.manifest.jsonl` | `generate_events.py --plan` output: the committed, timestamp-free event plan with ground truth |
| `export_evidence.py` | Joins `alerts.json` to the manifest via `full_log`, reads cases back from 1triage, writes `eval/operational/wazuh-lab/` |
| `run_lab.sh` | Orchestration: `up`, `run`, `export`, `down`, `all` |
| `runtime/` | Git-ignored per-run state: tokens, SQLite DB, logs, copied alert files |

## Run it

Prerequisites: Docker (Compose v2; Docker Desktop on Windows/macOS or Docker
Engine on Linux), Python 3.8+, `curl`, bash (Git Bash on Windows), and a built
binary:

```bash
cargo build -p triage-cli
deploy/wazuh-lab/run_lab.sh all     # up + run + export + down
```

or step by step:

```bash
deploy/wazuh-lab/run_lab.sh up       # random lab tokens, 1triage on 127.0.0.1:18080, manager, plugin install
deploy/wazuh-lab/run_lab.sh run      # append 170 scripted lines, wait for integratord to drain
deploy/wazuh-lab/run_lab.sh export   # write eval/operational/wazuh-lab/*
deploy/wazuh-lab/run_lab.sh down     # stop 1triage, remove container + volumes (image kept)
```

`up` takes about a minute once the image is pulled; `run` about 30 seconds.

What `up` does, in the order an operator would on a real manager:

1. generates two random `itg_` tokens (ingest, admin) into `runtime/` (mode 600);
2. starts `1triage serve --config deploy/wazuh-lab/1triage.lab.yaml`, bound to `127.0.0.1:18080`;
3. starts the manager container and checks it can reach `http://host.docker.internal:18080/healthz`;
4. runs `plugins/wazuh/install.sh --non-interactive --level 3 --allow-insecure-http` inside the container (plain HTTP is acceptable only because the traffic never leaves the machine);
5. runs `scripts/configure_manager.sh`, which merges the generated snippet into `ossec.conf`, runs `wazuh-analysisd -t`, and restarts the manager.

### Linux Docker Engine

`host.docker.internal` is mapped to the bridge gateway via `host-gateway`, but
a 1triage bound to `127.0.0.1` is not reachable from containers there. Bind it
to the bridge address instead (never `0.0.0.0` on a shared host):

```bash
TRIAGE_LAB_BIND_ADDR=172.17.0.1 deploy/wazuh-lab/run_lab.sh all   # docker0 address: ip addr show docker0
```

The lab was validated on Docker Desktop (Windows, WSL2 backend); the Linux
variant is untested.

## Scenarios

`python3 deploy/wazuh-lab/generate_events.py --scenarios` prints the table.
Ground truth is assigned per scenario and applies to every Wazuh alert whose
triggering log line came from that scenario (including correlation rules such
as 5712/5763/31151/40112 fired by the last line of a burst):

| Scenario | Lines | Disposition | Review | Category |
| --- | ---: | --- | --- | --- |
| `ssh_bruteforce_invalid_users` | 16 | true_positive | yes | brute_force |
| `ssh_bruteforce_root` | 10 | true_positive | yes | brute_force |
| `ssh_login_after_bruteforce` | 1 | true_positive | yes | credential_compromise |
| `ssh_user_typo` | 2 | benign_positive | no | benign_authentication |
| `ssh_routine_logins` | 8 | benign_positive | no | benign_authentication |
| `sudo_admin_activity` | 8 | benign_positive | no | admin_activity |
| `sudo_failed_password` | 1 | benign_positive | yes | admin_activity |
| `sudo_not_in_sudoers` | 3 | true_positive | yes | privilege_escalation |
| `web_health_checks` | 40 | benign_positive | no | health_check (Wazuh ignores, level 0) |
| `web_normal_browsing` | 20 | benign_positive | no | normal_traffic (Wazuh ignores, level 0) |
| `web_sqli` | 6 | true_positive | yes | web_attack |
| `web_xss` | 4 | true_positive | yes | web_attack |
| `web_xss_duplicates` | 8 | true_positive | yes | web_attack (identical request x8, dedupe exercise) |
| `web_path_traversal` | 3 | true_positive | yes | web_attack |
| `web_scanner_404_burst` | 20 | true_positive | yes | reconnaissance |
| `web_shellshock` | 1 | true_positive | yes | web_attack |
| `web_search_sql_words` | 3 | false_positive | no | signature_false_positive |
| `web_monitoring_404_burst` | 16 | benign_positive | no | monitoring_misconfiguration |

All addresses are RFC 5737 documentation ranges or RFC 1918 addresses; host
and user names are invented.

## Notes and limits

- `configure_manager.sh` disables SCA, FIM, rootcheck, syscollector,
  vulnerability detection, the indexer connector, and the default
  `full_command` localfiles so the only alerts in a run come from the scripted
  lines. Never run it against a real manager.
- `integrator.debug=2` is lab-only: verbose, and it logs alert temp-file
  names. It is what makes per-alert delivery visible in `ossec.log`.
- Wazuh correlation rules are time-based; exact counts of frequency rules
  (5712, 5763, 31151) can differ by one or two between runs.
- The manager's own "Wazuh server started" alert (rule 502) is forwarded at
  start-up, before the run marker; it is in 1triage but not in the evidence.
