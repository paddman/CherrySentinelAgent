#!/usr/bin/python3 -I
"""Local web detection extension for Cherry Sentinel Agent on Linux."""
import argparse
import fcntl
import ipaddress
import json
import os
import re
import tempfile
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

RULES = Path("/etc/cherrysentinel-agent/web-rules.json")
SETTINGS = Path("/opt/cherrysentinel-agent/appsettings.json")
STATE = Path("/var/lib/cherrysentinel-web-probes/cursor.json")
if not SETTINGS.exists():
    SETTINGS = Path("/opt/cherrysentinel/agent/appsettings.json")


def access_logs():
    domains = Path("/var/log/httpd/domains")
    logs = [Path("/var/log/httpd/access_log")]
    if domains.is_dir():
        logs.extend(path for path in sorted(domains.glob("*.log"))
                    if not path.name.endswith(".error.log") and not path.is_symlink())
    return logs


def new_cursor():
    # Establish a baseline on first installation, before any enforcement.
    positions = {}
    for path in access_logs():
        if path.is_file():
            info = path.stat()
            positions[str(path)] = {"inode": info.st_ino, "offset": info.st_size}
    return {"positions": positions}



RECORD = re.compile(rb'^(\S+) \S+ \S+ \[([^]]+)\] "[A-Z]+ ([^ "\r\n]+) HTTP/[\d.]+" (\d{3}) ')
RULE_ID = re.compile(r'(?:CVE-[0-9]{4}-[0-9]{4,19}|LOCAL-[A-Z0-9][A-Z0-9_-]{1,60})')
FIELDS = ("all", "any", "files")


def atomic_save(path, data, mode=0o600):
    fd, temp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf8") as stream:
            json.dump(data, stream, indent=2, ensure_ascii=False)
            stream.write("\n")
            os.fchmod(stream.fileno(), mode)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
    finally:
        Path(temp).unlink(missing_ok=True)


def validate(rules):
    if not isinstance(rules, list) or len(rules) > 256:
        raise ValueError("Expected a list of up to 256 rules")
    seen = set()
    for rule in rules:
        if not isinstance(rule, dict) or set(rule) - {"id", "title", "enabled", *FIELDS}:
            raise ValueError("Invalid rule or unknown field")
        key = rule.get("id", "")
        if not isinstance(key, str) or not RULE_ID.fullmatch(key) or key in seen:
            raise ValueError("Expected a unique CVE-YYYY-NNNN or LOCAL-... identifier")
        seen.add(key)
        title = rule.get("title")
        if not isinstance(title, str) or not title.strip() or not title.isprintable() or len(title) > 128:
            raise ValueError("Expected a printable title of 1 to 128 characters")
        if type(rule.get("enabled")) is not bool or not any(rule.get(k) for k in FIELDS):
            raise ValueError("An enabled flag and at least one match condition are required")
        for field in FIELDS:
            terms = rule.get(field, [])
            if not isinstance(terms, list) or len(terms) > 32:
                raise ValueError("Expected at most 32 terms per field")
            for term in terms:
                if not isinstance(term, str) or not term.isprintable() or not 2 <= len(term.strip()) <= 200:
                    raise ValueError("Each term must contain 2 to 200 printable characters")
                if field == "files" and (term.startswith("/") or term.endswith("/")):
                    raise ValueError("Specify filenames without leading or trailing slashes")


def matches(rule, path):
    if not rule["enabled"]:
        return False
    if not all(term.casefold() in path for term in rule.get("all", [])):
        return False
    if rule.get("any") and not any(term.casefold() in path for term in rule["any"]):
        return False
    if rule.get("files"):
        for filename in rule["files"]:
            suffix = "/" + filename.casefold()
            if path.endswith(suffix) or (filename == ".env" and "/.env." in path
                                         and "/" not in path.rsplit("/.env.", 1)[1]):
                return True
        return False
    return True


def normalize(target):
    path = target.partition("?")[0].partition("#")[0]
    for _ in range(2):
        decoded = unquote(path)
        if decoded == path:
            break
        path = decoded
    return " ".join(path.replace("\\", "/").casefold().split())


def manage(args):
    if args.command in ("add", "enable", "disable"):
        if os.geteuid() != 0:
            raise SystemExit("Run the change as root")
        lock = (RULES.parent / ".rules.lock").open("a")
        fcntl.flock(lock, fcntl.LOCK_EX)
    rules = json.loads(RULES.read_text())
    validate(rules)
    if args.command == "list":
        for rule in rules:
            print(rule["id"], "enabled" if rule["enabled"] else "disabled", rule["title"])
        return
    if args.command == "check":
        print("Valid rules:", len(rules))
        return
    if args.command == "test":
        path = normalize(args.path)
        print(", ".join(rule["id"] for rule in rules if matches(rule, path)) or "No match")
        return
    if args.command == "add":
        rule = {"id": args.id, "title": args.title, "enabled": True}
        for field in FIELDS:
            if getattr(args, field):
                rule[field] = getattr(args, field)
        rules.append(rule)
    else:
        rule = next((r for r in rules if r["id"] == args.id), None)
        if not rule:
            raise ValueError("Unknown rule")
        rule["enabled"] = args.command == "enable"
    validate(rules)
    atomic_save(RULES, rules, 0o644)
    print("Saved", args.id)

def collect(path, offset, rules, groups):
    with path.open("rb") as stream:
        info = os.fstat(stream.fileno())
        if offset <= info.st_size:
            stream.seek(offset)
        while stream.tell() < info.st_size:
            pos = stream.tell()
            line = stream.readline(65536)
            if not line.endswith(b"\n"):
                if len(line) < 65536:
                    stream.seek(pos)
                    break
                while line and not line.endswith(b"\n"):
                    line = stream.readline(65536)
                continue
            record = RECORD.match(line)
            if not record:
                continue
            raw_ip, raw_stamp, target, status = record.groups()
            try:
                source = str(ipaddress.ip_address(raw_ip.decode("ascii")))
                stamp = datetime.strptime(raw_stamp.decode("ascii"), "%d/%b/%Y:%H:%M:%S %z")
                normalized = normalize(target.decode("utf8", "replace"))
            except (ValueError, UnicodeError):
                continue
            for rule in rules:
                if not matches(rule, normalized):
                    continue
                key = (rule["id"], source)
                group = groups.setdefault(key, {"first": stamp, "last": stamp, "codes": Counter(),
                                                "logs": set(), "title": rule["title"]})
                group["first"] = min(stamp, group["first"])
                group["last"] = max(stamp, group["last"])
                group["codes"][status.decode("ascii")] += 1
                group["logs"].add(path.name)
            if len(groups) >= 90:
                break
        return {"inode": info.st_ino, "offset": stream.tell()}


def scan(state, rules):
    groups = {}
    positions = state.get("positions", {})
    for path in access_logs():
        previous = positions.get(str(path), {})
        if not path.is_file():
            continue
        offset = previous.get("offset", 0)
        if previous.get("inode") != path.stat().st_ino:
            if previous:
                for candidate in path.parent.glob(path.name + "*"):
                    if not candidate.is_symlink() and candidate.is_file() and candidate.stat().st_ino == previous["inode"]:
                        collect(candidate, offset, rules, groups)
                        break
            offset = 0
        positions[str(path)] = collect(path, offset, rules, groups)
    state["positions"] = positions
    return groups


def make_batch(config, groups):
    agent = config["Agent"]
    host = {"agentId": agent["AgentId"], "computerName": agent["ComputerName"]}
    batch = dict(host, idempotencyKey=uuid.uuid4().hex, sentAtUtc=datetime.now(timezone.utc).isoformat(),
                 agentVersion=config["Agent"].get("Version") or "linux-web-probes", alerts=[], securityEvents=[])
    for (rule_id, ip), group in groups.items():
        count = sum(group["codes"].values())
        evidence = {"first": group["first"].isoformat(), "last": group["last"].isoformat(),
                    "httpStatus": group["codes"], "logs": sorted(group["logs"])}
        detail = f"{ip} requests={count} HTTP={dict(group['codes'])}"
        shared = dict(host, sourceIp=ip, timestampUtc=group["last"].astimezone(timezone.utc).isoformat())
        batch["alerts"].append(dict(shared, alertId=uuid.uuid4().hex, ruleId=rule_id, ruleName=group["title"],
                                    severity=3, title=f"[Apache] {rule_id} {group['title']}", description=detail,
                                    eventCount=count, evidenceJson=json.dumps(evidence), logOnly=True))
        batch["securityEvents"].append(dict(shared, collectedAtUtc=batch["sentAtUtc"], eventId=9010,
                                            channel="apache", providerName="CherrySentinel.Linux.WebProbes",
                                            status=rule_id, subStatus=group["title"], rawXml=detail))
    return batch


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def send(server, batch):
    url = server["Url"].rstrip("/") + "/api/v1/ingest"
    if not url.startswith("https://") or not server["ApiKey"]:
        raise RuntimeError("Expected configured HTTPS Central and API key")
    request = Request(url, data=json.dumps(batch).encode(), headers={
        "Content-Type": "application/json", "X-Cherry-Api-Key": server["ApiKey"]})
    client = build_opener(ProxyHandler({}), NoRedirect())
    with client.open(request, timeout=15) as response:
        result = {k.lower(): v for k, v in json.load(response).items()}
    if result.get("accepted") is not True:
        raise RuntimeError("Central rejected batch")
    print("Central accepted", result.get("receivedcount"), "duplicate", result.get("duplicate"))
    for alert in batch["alerts"]:
        print(alert["ruleId"], alert["description"])


def run(preview):
    config = json.loads(SETTINGS.read_text())
    rules = json.loads(RULES.read_text())
    validate(rules)
    with (STATE.parent / "scan.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        state = json.loads(STATE.read_text()) if STATE.exists() else new_cursor()
        if "pending" not in state:
            groups = scan(state, rules)
            if preview:
                for (key, source), group in groups.items():
                    print(key, source, dict(group["codes"]))
                return
            if groups:
                state["pending"] = make_batch(config, groups)
            atomic_save(STATE, state)
        if preview:
            print("Pending alerts:", len(state["pending"]["alerts"]))
            return
        if "pending" in state:
            send(config["Server"], state["pending"])
            del state["pending"]
            atomic_save(STATE, state)


def main():
    parser = argparse.ArgumentParser(description="Cherry Sentinel Agent local Apache rules. Terms match decoded paths.")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("list", "check", "preview", "scan"):
        commands.add_parser(name)
    commands.add_parser("test", help="Check a path locally without submitting alerts").add_argument("path")
    for name in ("enable", "disable"):
        commands.add_parser(name).add_argument("id")
    add = commands.add_parser("add", help="Add an enabled rule with a CVE or LOCAL identifier")
    add.add_argument("id", help="CVE-YYYY-NNNN or LOCAL-NAME")
    add.add_argument("--title", required=True)
    add.add_argument("--all", action="append", help="Required substring, repeat for AND")
    add.add_argument("--any", action="append", help="At least one of these substrings, repeat for OR")
    add.add_argument("--file", dest="files", action="append", help="Path suffix without leading slash, repeat for alternatives")
    args = parser.parse_args()
    if args.command in ("scan", "preview"):
        run(args.command == "preview")
    else:
        manage(args)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, RuntimeError) as exc:
        raise SystemExit(str(exc)) from None

