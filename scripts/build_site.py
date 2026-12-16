#!/usr/bin/env python3
"""Generate site/rules.json for the GitHub Pages rule catalog."""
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
    path = ROOT / "site" / "rules.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(rules, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {path} ({len(rules)} rules)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
