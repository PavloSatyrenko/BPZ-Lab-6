from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import gate


def test_gate_blocks_when_secret_found(tmp_path, monkeypatch):
    b_path = tmp_path / "bandit.json"
    g_path = tmp_path / "gitleaks.json"
    b_path.write_text(json.dumps({"results": [{"issue_severity": "HIGH"}]}), encoding="utf-8")
    g_path.write_text(
        json.dumps([{"RuleID": "generic-api-key", "File": "target/config.py", "StartLine": 3}]),
        encoding="utf-8",
    )
    monkeypatch.setenv("BANDIT_REPORT", str(b_path))
    monkeypatch.setenv("GITLEAKS_REPORT", str(g_path))
    monkeypatch.delenv("MAX_HIGH", raising=False)
    assert gate.main() == 1


def test_gate_passes_when_no_secrets(tmp_path, monkeypatch):
    b_path = tmp_path / "bandit.json"
    g_path = tmp_path / "gitleaks.json"
    b_path.write_text(json.dumps({"results": [{"issue_severity": "HIGH"}]}), encoding="utf-8")
    g_path.write_text("[]", encoding="utf-8")
    monkeypatch.setenv("BANDIT_REPORT", str(b_path))
    monkeypatch.setenv("GITLEAKS_REPORT", str(g_path))
    monkeypatch.delenv("MAX_HIGH", raising=False)
    assert gate.main() == 0


def test_gate_fail_closed_when_report_missing(tmp_path, monkeypatch):
    b_path = tmp_path / "bandit.json"
    b_path.write_text(json.dumps({"results": []}), encoding="utf-8")
    monkeypatch.setenv("BANDIT_REPORT", str(b_path))
    monkeypatch.setenv("GITLEAKS_REPORT", str(tmp_path / "missing.json"))
    monkeypatch.delenv("MAX_HIGH", raising=False)
    assert gate.main() == 1
