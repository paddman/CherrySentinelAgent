"""Enforce the two opted-in Cherry Sentinel web rules via CSF temporary bans."""
import fcntl
import ipaddress
import json
import subprocess
import sys
from datetime import datetime, timezone, timedelta
from pathlib import Path

sys.path.insert(0, "/opt/cherrysentinel-agent")
import web_probes

STATE = Path("/var/lib/cherrysentinel-autoblock/cursor.json")
POLICY = Path("/etc/cherrysentinel-agent/web-autoblock.json")
TEMP_BANS = Path("/var/lib/csf/csf.tempban")
PORTS = "80,443"


def output(*command):
    return subprocess.check_output(command, text=True, timeout=10).strip()


def exemptions(policy):
    networks = [ipaddress.ip_network(s) for s in policy["exclude"]]
    for interface in json.loads(output("/usr/sbin/ip", "-j", "addr")):
        for entry in interface.get("addr_info", []):
            networks.append(ipaddress.ip_network(entry["local"]))
    for connection in output("/usr/sbin/ss", "-Htn", "state", "established", "( sport = :22 )").splitlines():
        peer = connection.split()[-1].rsplit(":", 1)[0].strip("[]").split("%")[0]
        networks.append(ipaddress.ip_network(peer))
    for filename in ["/etc/csf/csf.allow", "/etc/csf/csf.ignore",
                     "/etc/httpd/conf/extra/httpd-cloudflare.conf", "/var/lib/csf/csf.tempallow"]:
        if not Path(filename).exists() and filename.endswith(("cloudflare.conf", ".tempallow")):
            continue
        for line in Path(filename).read_text(errors="replace").splitlines():
            fields = line.partition("#")[0].split()
            if not fields:
                continue
            if filename.endswith("cloudflare.conf"):
                if fields[0].lower() not in ("remoteiptrustedproxy", "remoteipinternalproxy"):
                    continue
                networks.extend(ipaddress.ip_network(f, strict=False) for f in fields[1:])
                continue
            if filename.endswith(".tempallow"):
                fields = fields[0].split("|")[1:2]
            for value in fields[0].split("|") if fields else []:
                try:
                    networks.append(ipaddress.ip_network(value.removeprefix("s="), strict=False))
                except ValueError:
                    continue
    return networks


def in_set(address, name):
    set_name = ("chain_6_" if address.version == 6 else "chain_") + name
    result = subprocess.run(["/usr/sbin/ipset", "test", set_name, str(address)],
                            capture_output=True, text=True, timeout=3)
    if result.returncode == 0:
        return True
    if result.returncode == 1 and "is NOT in set" in result.stderr:
        return False
    raise RuntimeError("Cannot check " + set_name)


def banned(address):
    if not TEMP_BANS.exists():
        return False
    for line in TEMP_BANS.read_text(errors="replace").splitlines():
        fields = line.split("|", 5)
        if len(fields) == 6 and fields[1] == str(address) and fields[2] in (PORTS, "", "*") and fields[3] in ("in", "inout"):
            return True
    return False


def verify_drop(address):
    tool = "/usr/sbin/ip6tables" if address.version == 6 else "/usr/sbin/iptables"
    for port in PORTS.split(","):
        output(tool, "-w", "3", "-C", "DENYIN", "!", "-i", "lo", "-p", "tcp",
               "--dport", port, "-s", str(address), "-j", "DROP")


def block(address, rule, seconds):
    if banned(address):
        return
    output("/usr/sbin/csf", "-td", str(address), str(seconds), "-p", PORTS,
           "-d", "in", "CherrySentinel " + rule)
    if not banned(address):
        raise RuntimeError("CSF did not record a temporary ban for " + str(address))
    verify_drop(address)
    print("CSF DROP", address, "inbound TCP", PORTS, "seconds", seconds, rule, flush=True)


def eligible(address, excluded):
    return (address.is_global and not address.is_multicast and not address.is_reserved
            and not any(address in network for network in excluded)
            and not in_set(address, "ALLOW") and not in_set(address, "DENY"))


def enforce():
    policy = json.loads(POLICY.read_text())
    rules = json.loads(web_probes.RULES.read_text())
    web_probes.validate(rules)
    rules = [r for r in rules if r["enabled"] and r["id"] in policy["rules"]]
    state = json.loads(STATE.read_text()) if STATE.exists() else web_probes.new_cursor()
    groups = web_probes.scan(state, rules)
    if groups:
        excluded = exemptions(policy)
        now = datetime.now(timezone.utc)
        activated = datetime.fromisoformat(policy["since"])
        for (rule, source), group in groups.items():
            if group["last"] < activated:
                continue
            remaining = int((group["last"] + timedelta(hours=24) - now).total_seconds())
            if remaining < 2:
                continue
            address = ipaddress.ip_address(source)
            if address.version == 6 and address.ipv4_mapped:
                address = address.ipv4_mapped
            if eligible(address, excluded):
                block(address, rule, min(remaining, 86400))
    web_probes.atomic_save(STATE, state)


if __name__ == "__main__":
    with (STATE.parent / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        enforce()

