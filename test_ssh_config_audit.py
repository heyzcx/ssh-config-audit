#!/usr/bin/env python3
"""Tests for ssh_config_audit. Run: python3 -m unittest -v"""

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout

import ssh_config_audit as sca

SAMPLE = """\
# global defaults
ServerAliveInterval 60

Host vps1
    HostName 203.0.113.10
    User root
    Port 2222
    IdentityFile ~/.ssh/id_ed25519
    StrictHostKeyChecking no

Host vps1
    HostName 203.0.113.11
    Port 22
    Port 2200

Host *
    ForwardAgent yes

Host bad
    Port 99999
    ProxyJump bad
"""


def findings_for(text, check_files=False):
    blocks, includes = sca.parse(text)
    return sca.audit(blocks, includes, check_files=check_files)


class ParseTests(unittest.TestCase):
    def test_blocks_and_global(self):
        blocks, _ = sca.parse(SAMPLE)
        labels = [b.label for b in blocks]
        self.assertEqual(labels, ["(global)", "vps1", "vps1", "*", "bad"])

    def test_equals_separator(self):
        blocks, _ = sca.parse("Host a\n    Port=2200\n")
        self.assertEqual(blocks[1].options[0][2], "2200")

    def test_include_recorded_not_followed(self):
        _, includes = sca.parse("Include ~/.ssh/config.d/*\nHost a\n")
        self.assertEqual(includes[0][0], "~/.ssh/config.d/*")


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.findings = findings_for(SAMPLE)
        self.messages = [f["message"] for f in self.findings]

    def test_strict_host_key_checking_off_is_error(self):
        errors = [f for f in self.findings if f["severity"] == "error"]
        self.assertTrue(any("StrictHostKeyChecking" in f["message"]
                            for f in errors))

    def test_duplicate_alias_warned(self):
        self.assertTrue(any("duplicate Host alias 'vps1'" in m
                            for m in self.messages))

    def test_duplicate_option_in_block_warned(self):
        self.assertTrue(any("Port set again" in m for m in self.messages))

    def test_forward_agent_warned(self):
        self.assertTrue(any("ForwardAgent" in m for m in self.messages))

    def test_invalid_port_and_self_proxyjump_are_errors(self):
        errors = [f["message"] for f in self.findings
                  if f["severity"] == "error"]
        self.assertTrue(any("not a valid TCP port" in m for m in errors))
        self.assertTrue(any("ProxyJump points at itself" in m for m in errors))

    def test_missing_hostname_is_info(self):
        infos = [f["message"] for f in self.findings
                 if f["severity"] == "info"]
        self.assertTrue(any("no HostName" in m for m in infos))

    def test_missing_identity_file_warned(self):
        text = "Host a\n    HostName example.com\n    IdentityFile /no/such/key\n"
        findings = findings_for(text, check_files=True)
        self.assertTrue(any("does not exist" in f["message"]
                            for f in findings))

    def test_clean_config_has_no_warnings(self):
        text = ("Host a\n    HostName example.com\n    User deploy\n"
                "    IdentityFile ~/.ssh/id_ed25519\n")
        findings = findings_for(text)
        self.assertEqual(
            [f for f in findings if f["severity"] != "info"], [])


class CliTests(unittest.TestCase):
    def run_cli(self, text, *extra):
        with tempfile.NamedTemporaryFile(
                "w", suffix=".config", delete=False) as fh:
            fh.write(text)
            path = fh.name
        try:
            out = io.StringIO()
            with redirect_stdout(out):
                code = sca.main([path, "--no-file-check", *extra])
            return code, out.getvalue()
        finally:
            os.unlink(path)

    def test_exit_code_on_warnings(self):
        code, _ = self.run_cli(SAMPLE)
        self.assertEqual(code, 1)

    def test_fail_on_never(self):
        code, _ = self.run_cli(SAMPLE, "--fail-on", "never")
        self.assertEqual(code, 0)

    def test_json_output(self):
        code, out = self.run_cli(SAMPLE, "--json")
        data = json.loads(out)
        self.assertEqual(data["host_blocks"], 4)
        self.assertGreaterEqual(data["counts"]["error"], 3)

    def test_missing_file_exit_2(self):
        code = sca.main(["/no/such/config"])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
