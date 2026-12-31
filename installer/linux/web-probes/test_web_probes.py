"""Local regression tests. No network or live firewall needed."""
import ipaddress
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import web_autoblock
import web_block_report
import web_probes

RULES = Path(__file__).with_name("web-rules.json")


class WebRulesTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.log = self.root / "access_log"
        self.rules = json.loads(RULES.read_text())
        web_probes.validate(self.rules)
        self.log.write_bytes(b"")
        patcher = patch.object(web_probes, "access_logs", return_value=[self.log])
        patcher.start()
        self.addCleanup(patcher.stop)

    def append(self, target):
        with self.log.open("a") as output:
            output.write(f'192.0.2.10 - - [01/Jan/2026:12:00:00 +0000] "GET {target} HTTP/1.1" 404 0\n')

    def test_baseline_rotation_and_path_only(self):
        self.append("/.env")
        state = web_probes.new_cursor()
        self.append("/index.html?return=/.env")
        self.append("/config/%252eenv")
        self.append("/.env~")
        self.append("/.git/config")
        groups = web_probes.scan(state, self.rules)
        self.assertEqual(groups[("LOCAL-EXPOSED-CONFIG", "192.0.2.10")]["codes"], {"404": 3})
        self.assertFalse(web_probes.scan(state, self.rules))
        self.append("/.env")
        self.log.rename(self.root / "access_log.1")
        self.append("/.env.production")
        group = next(iter(web_probes.scan(state, self.rules).values()))
        self.assertEqual(group["codes"], {"404": 2})

    def test_duplicate_and_disabled_rules(self):
        with self.assertRaises(ValueError):
            web_probes.validate(self.rules + self.rules)
        rule = self.rules[1]
        rule["enabled"] = False
        self.assertFalse(web_probes.matches(rule, "/.env"))

    def test_administrator_and_local_addresses_are_exempt(self):
        protected = ipaddress.ip_network("8.8.8.0/24")
        with patch.object(web_autoblock, "in_set", side_effect=AssertionError):
            for address in ["8.8.8.8", "127.0.0.1", "::1", "192.168.0.1"]:
                self.assertFalse(web_autoblock.eligible(ipaddress.ip_address(address), [protected]))

    def test_report_requires_verified_unit(self):
        sample = dict(_UID="0", _SYSTEMD_UNIT="cherrysentinel-web-autoblock.service",
                      MESSAGE="CSF DROP 192.0.2.10 inbound TCP 80,443 seconds 86400 LOCAL-EXPOSED-CONFIG",
                      __REALTIME_TIMESTAMP="1767225600000000")
        self.assertEqual(web_block_report.decode(sample)["ttlSeconds"], 86400)
        self.assertIsNone(web_block_report.decode(dict(sample, _UID="1000")))
        self.assertIsNone(web_block_report.decode(dict(sample, MESSAGE="pending")))

    def test_retry_keeps_original_batch(self):
        settings = self.root / "config.json"
        settings.write_text(json.dumps({"Agent": {"AgentId": "test", "ComputerName": "test"}, "Server": {}}))
        state = self.root / "cursor.json"
        state.write_text(json.dumps(web_probes.new_cursor()))
        self.append("/.env")
        with patch.multiple(web_probes, SETTINGS=settings, STATE=state, RULES=RULES), \
             patch.object(web_probes, "send", side_effect=[OSError, None]) as send:
            with self.assertRaises(OSError):
                web_probes.run(False)
            web_probes.run(False)
            web_probes.run(False)
            self.assertEqual(send.call_count, 2)
            self.assertEqual(send.call_args_list[0], send.call_args_list[1])
            self.assertNotIn("pending", json.loads(state.read_text()))


if __name__ == "__main__":
    unittest.main()
