# Contributing to memorylint

Contributions of new memory-store parsers (e.g., Letta/MemGPT, Chroma exports, OpenClaw `MEMORY.md` variants), adversarial sleeper-trigger test cases, and detector refinements are welcome.

## Local Setup

```bash
pip install -e ".[dev]"
python -m pytest -v
python benchmarks/run_benchmark.py
```

Please keep Clean Architecture layer boundaries intact (`tests/test_architecture.py` enforces them automatically) and add both positive adversarial tests and benign false-positive guards for any new rule.
