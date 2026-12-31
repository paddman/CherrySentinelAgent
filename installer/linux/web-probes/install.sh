#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
    echo "Run as root" >&2
    exit 1
fi
cd -- "$(dirname -- "$0")"
/usr/bin/python3 -I - <<'PY'
import json
import sys
from pathlib import Path
from urllib.parse import urlsplit

if sys.version_info < (3, 9):
    sys.exit("Python 3.9 or later is required")
for base in ("/opt/cherrysentinel-agent", "/opt/cherrysentinel/agent"):
    path = Path(base, "appsettings.json")
    if path.is_file():
        config = json.loads(path.read_text())
        break
else:
    sys.exit("Install and register the Linux agent first")
server = config["Server"]
if urlsplit(server["Url"]).scheme != "https" or not server.get("ApiKey") or not config["Agent"].get("AgentId"):
    sys.exit("Configure HTTPS Central and register this agent before installing")
PY

app=/opt/cherrysentinel-agent
etc=/etc/cherrysentinel-agent
if ! getent group cherrysentinel >/dev/null; then
    groupadd --system cherrysentinel
fi
if ! id cherrysentinel >/dev/null 2>&1; then
    useradd --system --no-create-home --gid cherrysentinel --shell /usr/sbin/nologin cherrysentinel
fi

# Root executes the optional CSF helper and imports web_probes from this directory.
for dir in "$app" "$etc"; do
    if [[ -L "$dir" ]] || { [[ -e "$dir" ]] && [[ -n "$(find "$dir" -maxdepth 0 \( ! -user root -o -perm /022 \) -print)" ]]; }; then
        echo "Expected a root-owned directory without group or other write access at $dir" >&2
        exit 1
    fi
    if [[ ! -d "$dir" ]]; then
        install -d -m 0750 -g cherrysentinel "$dir"
    fi
done

install -m 0750 -g cherrysentinel web_probes.py web_block_report.py "$app/"
install -m 0700 web_autoblock.py "$app/"
if [[ ! -e "$etc/web-rules.json" ]]; then
    install -m 0644 web-rules.json "$etc/"
fi
if [[ ! -e "$etc/web-autoblock.json" ]]; then
    /usr/bin/python3 -I - "$etc/web-autoblock.json" <<'PY'
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

policy = json.loads(Path("web-autoblock.example.json").read_text())
policy["since"] = datetime.now(timezone.utc).isoformat()
with os.fdopen(os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as stream:
    json.dump(policy, stream, indent=2)
    stream.write("\n")
PY
fi
ln -sfn "$app/web_probes.py" /usr/local/sbin/cherrysentinel-rule
install -m 0644 cherrysentinel-web-probes.{service,timer} \
    cherrysentinel-web-autoblock.service cherrysentinel-block-report.service /etc/systemd/system/
if command -v restorecon >/dev/null; then
    restorecon "$app"/web_{probes,autoblock,block_report}.py "$etc"/web-*.json \
        /usr/local/sbin/cherrysentinel-rule /etc/systemd/system/cherrysentinel-web* \
        /etc/systemd/system/cherrysentinel-block-report.service
fi
/usr/local/sbin/cherrysentinel-rule check
systemctl daemon-reload
systemctl enable --now cherrysentinel-web-probes.timer
systemctl start cherrysentinel-web-probes.service
