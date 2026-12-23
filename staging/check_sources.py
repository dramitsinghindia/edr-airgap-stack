#!/usr/bin/env python3
"""Check that every http source in sources.yml resolves (HEAD, following redirects). Used in CI."""
import sys
import urllib.request
from pathlib import Path

import yaml

bad = 0
for s in yaml.safe_load(Path(__file__).with_name("sources.yml").read_text())["sources"]:
    if s.get("type", "http") != "http":
        continue
    req = urllib.request.Request(s["url"], method="HEAD", headers={"User-Agent": "edrctl-staging-check/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:  # noqa: S310 - fixed https sources
            print(f"ok   {r.status} {s['url']}")
    except Exception as exc:  # noqa: BLE001
        bad += 1
        print(f"FAIL {exc} {s['url']}")
sys.exit(1 if bad else 0)
