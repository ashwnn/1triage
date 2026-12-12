#!/bin/sh
# Runs INSIDE the lab Wazuh manager container, as root, after
# plugins/wazuh/install.sh has written the integration snippet.
#
#   1. creates the monitored lab log files;
#   2. turns off manager self-monitoring modules (SCA, FIM, rootcheck,
#      syscollector, vulnerability detection, indexer connector) so the only
#      alerts produced during a run come from the scripted log lines;
#   3. appends the lab <localfile> blocks and the installer-generated
#      custom-1triage <integration> block to ossec.conf (idempotent);
#   4. enables integratord debug logging for evidence capture;
#   5. validates the configuration and restarts the manager.
#
# Never used against a real manager: it rewrites module settings wholesale.
set -eu

WAZUH_HOME=${WAZUH_HOME:-/var/ossec}
CONF="$WAZUH_HOME/etc/ossec.conf"
SNIPPET="$WAZUH_HOME/etc/1triage-integration.snippet.xml"
LAB_CONF=/lab/config/lab-ossec.conf
LAB_OPTIONS=/lab/config/local_internal_options.lab.conf
LOG_DIR=/var/log/1triage-lab

[ -f "$SNIPPET" ] || { echo "missing $SNIPPET; run plugins/wazuh/install.sh first" >&2; exit 1; }

mkdir -p "$LOG_DIR"
touch "$LOG_DIR/auth.log" "$LOG_DIR/access.log"
chmod 755 "$LOG_DIR"
chmod 644 "$LOG_DIR/auth.log" "$LOG_DIR/access.log"

[ -f "$CONF.pre-1triage-lab" ] || cp -p "$CONF" "$CONF.pre-1triage-lab"

CONF="$CONF" SNIPPET="$SNIPPET" LAB_CONF="$LAB_CONF" python3 - <<'PY'
import os
import re

conf_path = os.environ["CONF"]
original = open(conf_path + ".pre-1triage-lab", encoding="utf-8").read()
text = original


def sub_block(text, tag, inner_pattern, replacement):
    close = "</%s>" % tag.split()[0]
    # Never let the match run past the end of the block being edited.
    within = r"(?:(?!%s).)*?" % re.escape(close)
    pattern = re.compile(
        r"(<%s>%s)%s(%s%s)" % (tag, within, inner_pattern, within, re.escape(close)), re.S
    )
    new, count = pattern.subn(lambda m: m.group(1) + replacement + m.group(2), text, count=1)
    if count != 1:
        raise SystemExit("could not adjust <%s> in ossec.conf" % tag)
    return new


text = sub_block(text, "syscheck", r"<disabled>no</disabled>", "<disabled>yes</disabled>")
text = sub_block(text, "rootcheck", r"<disabled>no</disabled>", "<disabled>yes</disabled>")
text = sub_block(text, 'wodle name="syscollector"', r"<disabled>no</disabled>", "<disabled>yes</disabled>")
text = sub_block(text, "sca", r"<enabled>yes</enabled>", "<enabled>no</enabled>")
text = sub_block(text, "vulnerability-detection", r"<enabled>yes</enabled>", "<enabled>no</enabled>")
text = sub_block(text, "indexer", r"<enabled>yes</enabled>", "<enabled>no</enabled>")
# The default netstat/last full_command localfiles emit their own alerts
# every few minutes; drop them so only scripted events reach integratord.
text = re.sub(r"\s*<localfile>\s*<log_format>full_command</log_format>.*?</localfile>", "", text, flags=re.S)

lab = open(os.environ["LAB_CONF"], encoding="utf-8").read()
snippet = open(os.environ["SNIPPET"], encoding="utf-8").read()
text = (
    text.rstrip()
    + "\n\n<!-- BEGIN 1triage lab (configure_manager.sh) -->\n"
    + lab.strip()
    + "\n\n<ossec_config>\n"
    + snippet.strip()
    + "\n</ossec_config>\n<!-- END 1triage lab -->\n"
)
with open(conf_path, "w", encoding="utf-8") as handle:
    handle.write(text)
PY
chown root:wazuh "$CONF"
chmod 660 "$CONF"

OPTS="$WAZUH_HOME/etc/local_internal_options.conf"
grep -q '^integrator.debug=' "$OPTS" 2>/dev/null || cat "$LAB_OPTIONS" >>"$OPTS"

# Configuration validation: analysisd -t parses ossec.conf and the ruleset.
"$WAZUH_HOME/bin/wazuh-analysisd" -t
"$WAZUH_HOME/bin/wazuh-control" restart >/dev/null
sleep 5
"$WAZUH_HOME/bin/wazuh-control" status | grep -E 'analysisd|logcollector|integratord'
