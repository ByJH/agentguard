# Contributing

## Dev setup

```bash
conda create -n agentguard python=3.11 -y
conda activate agentguard
pip install -e .[dev]
docker compose up -d
```

## Running tests

```bash
pytest                    # full suite (needs Docker for sandbox tests)
pytest -m "not docker"    # unit + API only, no Docker required
ruff check src tests
```

## Adding a block rule

Edit `src/agentguard/policy/patterns.yaml` and add a parametrized test case
to `tests/fixtures/malicious_cases.json` with `expect: deny`. Restart the API
so the YAML reloads.

## Commit style

Short imperative subject (under 70 chars). Explain the why in the body, not
the what. Reference an issue if there is one.
