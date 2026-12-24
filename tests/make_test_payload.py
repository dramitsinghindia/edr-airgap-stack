#!/usr/bin/env python3
"""Create a bundle payload with dummy vendor files, for testing the agent packages (CI).

    python3 tests/make_test_payload.py <dir>     # after staging/prepare.sh has built build/edr-config
"""
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import build_agent_packages as b  # noqa: E402

out = Path(sys.argv[1])
shutil.copytree(ROOT / "build" / "edr-config", out / "edr-config", dirs_exist_ok=True)
for spec in b.platforms(b.versions()).values():
    for rel in spec["files"]:
        p = out / rel.rstrip("?")
        if not p.exists():
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(b"test payload " + rel.encode() + b"\n" * 4096)
print(f"test payload in {out}")
