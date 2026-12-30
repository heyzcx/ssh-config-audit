#!/usr/bin/env python3
"""Audit an OpenSSH client config for common mistakes and risky settings.

Zero-dependency. Parses Host blocks (and the global section before the
first Host), then reports duplicate aliases, settings ssh silently
ignores, missing identity files, and options that weaken security.
"""

import argparse
import json
import os
import sys

# keyword -> (risky values, severity, message)
RISKY = {
    "stricthostkeychecking": (
        {"no", "off"},
        "error",
        "StrictHostKeyChecking is off: host keys are not verified (MITM risk)",
    ),
    "forwardagent": (
        {"yes"},
        "warning",
        "ForwardAgent yes: a compromised server can use your agent keys",
    ),
    "passwordauthentication": (
        {"yes"},
        "warning",
        "PasswordAuthentication yes: prefer key-only auth where possible",
    ),
    "permitlocalcommand": (
        {"yes"},
        "warning",
        "PermitLocalCommand yes: LocalCommand runs on your machine at connect",
    ),
}


class Block:
    def __init__(self, patterns, line_no):
        self.patterns = patterns  # list of Host patterns, [] for global
        self.line_no = line_no
        self.options = []  # (keyword_lower, keyword_as_written, value, line_no)

    @property
    def label(self):
        return " ".join(self.patterns) if self.patterns else "(global)"


def parse(text):
    """Split config text into blocks. Returns (blocks, includes)."""
    blocks = [Block([], 0)]
    includes = []
    for line_no, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        # keyword and value are separated by whitespace or '='
        if "=" in line and (line.index("=") < len(line.split()[0]) + 1):
            keyword, _, value = line.partition("=")
            keyword, value = keyword.strip(), value.strip()
        else:
            parts = line.split(None, 1)
            keyword = parts[0]
            value = parts[1].strip() if len(parts) > 1 else ""
        key = keyword.lower()
        if key == "host":
            blocks.append(Block(value.split(), line_no))
        elif key == "match":
            # Match blocks apply conditionally; treat as their own block so
            # their options are not attributed to the previous Host.
            blocks.append(Block(["Match:" + value], line_no))
        elif key == "include":
            includes.append((value, line_no))
        else:
            blocks[-1].options.append((key, keyword, value, line_no))
    return blocks, includes


def finding(severity, block, line_no, message):
    return {
        "severity": severity,
        "host": block.label if block else None,
        "line": line_no,
        "message": message,
    }


def audit(blocks, includes, check_files=True):
    findings = []

    for value, line_no in includes:
        findings.append(
            finding("info", None, line_no,
                    f"Include {value!r} is not followed by this audit; "
                    "audit included files separately")
        )

    seen_aliases = {}
    for block in blocks:
        for pattern in block.patterns:
            if pattern.startswith(("Match:", "!", "*")) or "*" in pattern or "?" in pattern:
                continue
            if pattern in seen_aliases:
                findings.append(finding(
                    "warning", block, block.line_no,
                    f"duplicate Host alias {pattern!r} "
                    f"(first defined on line {seen_aliases[pattern]}); "
                    "ssh merges both blocks, first value wins per option"))
            else:
                seen_aliases[pattern] = block.line_no

        seen_keys = {}
        opts = {}
        for key, written, value, line_no in block.options:
            if key in seen_keys:
                findings.append(finding(
                    "warning", block, line_no,
                    f"{written} set again in this block; ssh uses the first "
                    f"value (line {seen_keys[key]}) and ignores this one"))
            else:
                seen_keys[key] = line_no
                opts[key] = (value, line_no)

            if key in RISKY:
                risky_values, severity, message = RISKY[key]
                if value.lower() in risky_values:
                    findings.append(finding(severity, block, line_no, message))

            if key == "port":
                try:
                    port = int(value)
                    if not 1 <= port <= 65535:
                        raise ValueError
                except ValueError:
                    findings.append(finding(
                        "error", block, line_no,
                        f"Port {value!r} is not a valid TCP port (1-65535)"))

            if key == "identityfile" and check_files and "%" not in value:
                path = os.path.expanduser(value)
                if not os.path.isfile(path):
                    findings.append(finding(
                        "warning", block, line_no,
                        f"IdentityFile {value!r} does not exist"))

            if key == "proxyjump" and value in block.patterns:
                findings.append(finding(
                    "error", block, line_no,
                    f"ProxyJump points at itself ({value!r})"))

        concrete = [p for p in block.patterns
                    if "*" not in p and "?" not in p
                    and not p.startswith(("Match:", "!"))]
        if concrete and "hostname" not in opts:
            findings.append(finding(
                "info", block, block.line_no,
                "no HostName: the alias itself must resolve in DNS"))

    order = {"error": 0, "warning": 1, "info": 2}
    findings.sort(key=lambda f: (order[f["severity"]], f["line"]))
    return findings


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Audit an OpenSSH client config for common mistakes "
                    "and risky settings.")
    parser.add_argument("path", nargs="?", default="~/.ssh/config",
                        help="config file to audit (default: ~/.ssh/config, "
                             "'-' for stdin)")
    parser.add_argument("--json", action="store_true",
                        help="emit findings as JSON")
    parser.add_argument("--no-file-check", action="store_true",
                        help="do not check that IdentityFile paths exist")
    parser.add_argument("--fail-on", choices=("error", "warning", "never"),
                        default="warning",
                        help="lowest severity that makes the exit code 1 "
                             "(default: warning)")
    args = parser.parse_args(argv)

    if args.path == "-":
        text = sys.stdin.read()
        source = "<stdin>"
    else:
        source = os.path.expanduser(args.path)
        try:
            with open(source, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError as exc:
            print(f"error: cannot read {source}: {exc.strerror}",
                  file=sys.stderr)
            return 2

    blocks, includes = parse(text)
    findings = audit(blocks, includes, check_files=not args.no_file_check)
    counts = {s: sum(1 for f in findings if f["severity"] == s)
              for s in ("error", "warning", "info")}
    host_count = sum(1 for b in blocks if b.patterns)

    if args.json:
        print(json.dumps(
            {"source": source, "host_blocks": host_count,
             "counts": counts, "findings": findings},
            indent=2, ensure_ascii=False))
    else:
        for f in findings:
            where = f"line {f['line']}"
            if f["host"]:
                where += f" [{f['host']}]"
            print(f"{f['severity'].upper():7} {where}: {f['message']}")
        print(f"\n{host_count} Host block(s), {counts['error']} error(s), "
              f"{counts['warning']} warning(s), {counts['info']} info")

    if args.fail_on == "never":
        return 0
    threshold = {"error": ("error",), "warning": ("error", "warning")}
    return 1 if any(counts[s] for s in threshold[args.fail_on]) else 0


if __name__ == "__main__":
    sys.exit(main())
