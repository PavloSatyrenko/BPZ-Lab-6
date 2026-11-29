# БПЗ — Лабораторна робота №6 (Варіант 18)

Автоматизований контроль захищеності в CI/CD (SAST: Bandit/Semgrep, SCA/SBOM: pip-audit/CycloneDX, сканування секретів: Gitleaks, quality gate у `gate.py`).

## Запуск перевірок локально

```bash
python gate.py
pytest -v tests/test_gate.py
```
