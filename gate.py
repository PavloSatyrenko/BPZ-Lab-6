from __future__ import annotations

import json
import os
import sys
from typing import Any


def load(path: str) -> Any | None:
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, json.JSONDecodeError):
        return None


def bandit_high(report: dict) -> int:
    return sum(1 for r in report.get("results", []) if r.get("issue_severity") == "HIGH")


def secrets_found(report: Any) -> list[dict]:
    if isinstance(report, list):
        return report
    if isinstance(report, dict):
        if isinstance(report.get("findings"), list):
            return report["findings"]
        if isinstance(report.get("results"), list):
            return report["results"]
    raise ValueError("Invalid gitleaks report format")


def main() -> int:
    bandit_path = os.environ.get("BANDIT_REPORT", "bandit.json")
    gitleaks_path = os.environ.get("GITLEAKS_REPORT", "gitleaks.json")

    bandit = load(bandit_path)
    if bandit is None:
        print("::error::Quality gate: missing or invalid bandit.json")
        return 1
    high = bandit_high(bandit)
    print(f"Bandit HIGH: {high}")

    max_high_env = os.environ.get("MAX_HIGH")
    if max_high_env is not None and high > int(max_high_env):
        print(f"::error::Quality gate: Bandit HIGH ({high}) > {max_high_env}")
        return 1

    raw_secrets = load(gitleaks_path)
    if raw_secrets is None:
        print("::error::Quality gate: missing or invalid gitleaks.json")
        return 1
    try:
        findings = secrets_found(raw_secrets)
    except ValueError as exc:
        print(f"::error::Quality gate: {exc}")
        return 1

    print(f"Gitleaks secrets: {len(findings)}")
    if findings:
        for item in findings[:5]:
            print(f"::error::Secret [{item.get('RuleID', 'unknown')}] in {item.get('File', '?')}:{item.get('StartLine', '?')}")
        return 1

    print("Quality gate: passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
