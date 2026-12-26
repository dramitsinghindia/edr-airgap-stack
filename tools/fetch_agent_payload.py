#!/usr/bin/env python3
"""Fetch only the vendor files the endpoint installers embed, using the bundle's own source definitions.

    python3 tools/fetch_agent_payload.py --out payload

Reads staging/sources.yml, keeps the sources the single-file installers need (Wazuh agent packages,
Velociraptor, Sysmon, Falco) and fetches them with the same code as `edrctl bundle build`, signature
checks included. Then add edr-config/ (staging/prepare.sh) and run tools/build_agent_packages.py.
Used by .github/workflows/release.yml; on the staging machine the full bundle build does all of this.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import build_agent_packages as packages  # noqa: E402
from edrctl import bundle  # noqa: E402

COMPONENTS = {"velociraptor", "sysmon", "falco"}


def agent_sources(defs: dict) -> dict:
    keep = []
    for item in defs["sources"]:
        name = Path(item.get("dest") or item.get("url", "")).name
        if item["component"] in COMPONENTS or (item["component"] == "wazuh-packages" and name.startswith("wazuh-agent")):
            keep.append(item)
    return {"sources": keep}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", required=True, help="payload directory to fill")
    ap.add_argument("--sources", default=str(ROOT / "staging" / "sources.yml"))
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    bundle.fetch_sources(agent_sources(yaml.safe_load(Path(a.sources).read_text())), out)
    # every file a package needs must now be there (edr-config/ comes from staging/prepare.sh)
    missing = [rel for spec in packages.platforms(packages.versions()).values() for rel in spec["files"]
               if not rel.endswith("?") and not rel.startswith("edr-config/") and not (out / rel).is_file()]
    if missing:
        print("missing after fetch:", *missing, sep="\n  ")
        return 1
    print(f"agent payload in {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
