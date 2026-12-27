# Contributing

## Development setup

```bash
python -m venv .venv
source .venv/bin/activate          # Windows Git Bash: source .venv/Scripts/activate
pip install -r requirements-dev.txt
# Alternatively: pip install -e ".[dev]"

export PYTHONPATH=src
python -m pytest -q
```

Tests use only synthetic fixtures and temporary directories. See `eval_public/`
and `docs/` for the reproducible evaluation workflows. The optional
Playwright-based QA scripts (`eval_live/frontend_qa.py`,
`tools/measure_visible.py`) need `pip install -e ".[eval]"`; set
`GUARD_CHROME_EXECUTABLE` to use a specific Chrome binary instead of Playwright's
managed browser.

## Guidelines

- Keep the default runtime behavior read-only and alert-only: do not execute
  commands from logs, modify Session files, or add blocking/rollback actions.
- Add or update tests for parser, rule, store, web API and review-mode changes.
- Do not commit `.env`, `notify.yaml`, Session JSONL files, SQLite databases,
  baselines, real credentials or private deployment details. Use the example
  templates in `deploy/` and `.env.example`.
- When reusing third-party code, record the upstream repository, pinned commit,
  license and local modifications, and keep the required license notices.
- Update `README.md`, the relevant `docs/` page and `CHANGELOG.md` for
  user-visible changes.
- Keep diffs focused; avoid unrelated formatting churn.

## Submitting changes

1. Create a topic branch from `main`.
2. Run `python -m pytest -q` and, if Docker is available, `docker compose config`.
3. Open a pull request describing the change, the tests run and any limitations.
