"""Forward verified Cherry Sentinel CSF actions to this agent's Central collector."""
import fcntl
import ipaddress
import json
import re
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, "/opt/cherrysentinel-agent")
import web_probes

STATE = Path("/var/lib/cherrysentinel-block-report/state.json")
DROP = re.compile(r"CSF DROP (\S+) inbound TCP 80,443 seconds (\d+) (CVE-2026-142748|LOCAL-EXPOSED-CONFIG)")


def decode(entry):
    match = DROP.fullmatch(entry["MESSAGE"])
    if not match or entry.get("_UID") != "0" or entry.get("_SYSTEMD_UNIT") != "cherrysentinel-web-autoblock.service":
        return None
    ip, seconds, rule = match.groups()
    at = datetime.fromtimestamp(int(entry["__REALTIME_TIMESTAMP"]) / 1000000, timezone.utc)
    return dict(ip=str(ipaddress.ip_address(ip)), at=at.isoformat(), mode="temporary",
                ports="80,443/tcp", ttlSeconds=int(seconds), rule=rule)


def read_actions(state):
    # Use trusted journald unit/UID metadata and only the post-verification DROP line.
    journal = subprocess.run(["/usr/bin/journalctl", "-q", "--no-pager", "-o", "json",
                              "_SYSTEMD_UNIT=cherrysentinel-web-autoblock.service", "_UID=0",
                              "--since=@" + str(state["since"]), "--grep=^CSF DROP "],
                             capture_output=True, text=True, timeout=12)
    if journal.returncode and (journal.returncode != 1 or journal.stderr.strip()):
        raise RuntimeError("Cannot read Cherry Sentinel block confirmations")
    actions = []
    for line in journal.stdout.splitlines():
        entry = json.loads(line)
        stamp = int(entry["__REALTIME_TIMESTAMP"])
        if stamp <= state.get("lastUsec", 0):
            continue
        action = decode(entry)
        if action:
            actions.append(action)
            state["lastUsec"] = stamp
            state["since"] = stamp // 1000000
            if len(actions) >= 40:
                break
    return actions


def make_report(config, actions):
    batch = web_probes.make_batch(config, {})
    host = {field: batch[field] for field in ("agentId", "computerName")}
    for action in actions:
        detail = json.dumps(dict(action, firewall="CSF", action="DROP", verified=True), separators=(",", ":"))
        batch["securityEvents"].append(dict(host, sourceIp=action["ip"], timestampUtc=action["at"],
            collectedAtUtc=batch["sentAtUtc"], eventId=9011, channel="firewall",
            providerName="CherrySentinel.Linux.CSF", status="CSF_DROP_CONFIRMED",
            subStatus=action["rule"], rawXml=detail))
    summary = "Automatic inbound CSF blocks verified on TCP 80,443"
    text = f"{summary}: {len(actions)} source(s). " + ", ".join(a["ip"] for a in actions)
    batch["alerts"].append(dict(host, alertId=uuid.uuid4().hex, ruleId="LNX_CSF_BLOCK_CONFIRMED",
        ruleName="Cherry Sentinel CSF enforcement", severity=0, logOnly=True,
        timestampUtc=max(a["at"] for a in actions), eventCount=len(actions),
        title=f"[CSF] {summary} ({len(actions)})", description=text[:500],
        sourceIp=actions[0]["ip"] if len(actions)==1 else None, evidenceJson=json.dumps(actions)))
    return batch


def report():
    with (STATE.parent / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if STATE.exists():
            state = json.loads(STATE.read_text())
        else:
            policy = json.loads(Path("/etc/cherrysentinel-agent/web-autoblock.json").read_text())
            state = {"since": int(datetime.fromisoformat(policy["since"]).timestamp())}
        config = json.loads(web_probes.SETTINGS.read_text())
        if "pending" not in state:
            actions = read_actions(state)
            if not actions:
                return
            state["pending"] = make_report(config, actions)
            web_probes.atomic_save(STATE, state)
        web_probes.send(config["Server"], state["pending"])
        state["lastAccepted"] = {"batch": state["pending"]["idempotencyKey"],
                                 "events": len(state["pending"]["securityEvents"]),
                                 "at": datetime.now(timezone.utc).isoformat()}
        del state["pending"]
        web_probes.atomic_save(STATE, state)


if __name__ == "__main__":
    report()

