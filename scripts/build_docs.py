#!/usr/bin/env python3
"""Generate docs/rules.md from the agent-preflight CLI catalog."""
import argparse
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", default="agent-preflight")
    args = ap.parse_args()
    out = subprocess.check_output([args.binary, "rules", "-format", "json"], text=True, encoding="utf-8")
    rules = json.loads(out)
    lines = [
        "# Rule catalog",
        "",
        "`agent-preflight` validates agent and MCP configuration offline. Every rule records the upstream documentation or format it was derived from.",
        "",
        "Run `agent-preflight rules` for the catalog and `agent-preflight explain <rule-id>` for one rule.",
        "",
    ]
    for rule in rules:
        lines += [
            f"## {rule['id']}",
            "",
            f"**Severity:** {rule['default_severity']}  ",
            f"**Title:** {rule['title']}",
            "",
            rule["description"],
            "",
            f"**Reference:** {rule.get('reference', '')}",
            "",
        ]
    path = ROOT / "docs" / "rules.md"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {path} ({len(rules)} rules)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
