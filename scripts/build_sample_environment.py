"""Build samples/environment.json: a fictional client from three Trivy scans.

Usage:
  python scripts/build_sample_environment.py WEB_SCAN API_SCAN DB_SCAN

Scans come from outdated *public* container images (see design.md). The
client, asset names and settings are fictional.
"""

import json
import sys
from pathlib import Path

from patchfirst import inputs, paths

ASSETS = [  # (id, name, type, internet_exposed, admin_privileges, sensitive_data)
    ("web-frontend", "The public website", "ECS container (nginx)", True, False, False),
    ("patient-portal-api", "The patient portal API", "ECS container (Python)", True, True, True),
    ("patient-db", "The patient records database", "EC2 instance (PostgreSQL)", False, False, True),
]


def main(argv: list[str]) -> int:
    if len(argv) != len(ASSETS):
        print(__doc__)
        return 1
    assets = []
    for (aid, name, typ, exposed, admin, sensitive), scan in zip(ASSETS, argv):
        report = json.loads(Path(scan).read_text(encoding="utf-8"))
        assets.append({"id": aid, "name": name, "type": typ, "internet_exposed": exposed,
                       "admin_privileges": admin, "sensitive_data": sensitive,
                       "cves": inputs.cves_from_trivy(report)})
    env = {"client": "Example Dental Group (fictional)", "assets": assets}
    out = paths.SAMPLES / "environment.json"
    out.write_text(json.dumps(env, indent=1), encoding="utf-8")
    print(f"wrote {out.relative_to(paths.ROOT).as_posix()}: "
          + ", ".join(f"{a['id']}={len(a['cves'])} CVEs" for a in assets))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
