# bfl-local

Local Django static analyzer, incident-guided draft builder, approved JSON recipe workflow, deterministic `pytest` regression-test generator, and structured JUnit XML verifier for **Backend Failure Lens (BFL)**.

> **Status:** Local development package only — **not** published on PyPI.

`bfl-local` is independent from `bfl-benchmark-app` and `bfl-sdk`. All source inspection, recipe approval, test generation, and test execution stay strictly on the developer's machine.

## Installation

Install from a local wheel or editable checkout into your Django project's virtual environment:

```bash
# From a locally built wheel
pip install /path/to/bfl_local-0.1.0-py3-none-any.whl

# Or editable checkout for development
pip install -e /path/to/bfl-local
```

Optional: to fetch incidents from a BFL server and submit verification summaries, also install `bfl-sdk` locally:

```bash
pip install -e /path/to/bfl-sdk
```

`bfl-local` declares zero mandatory runtime dependencies (`requires-python = ">=3.11"`). `bfl-local --help` and `<command> --help` work without Django installed; analysis, approval, generation, and verification commands require your host project's Django, Django REST Framework, and `pytest`.

## Basic CLI Usage

```bash
# 1. Read-only static analysis
bfl-local analyze --settings myproj.settings --pythonpath . --format text

# 2. Incident-guided draft recipe
bfl-local draft --settings myproj.settings --pythonpath . --incident-json incident.json --format json

# 3. Review & approve a recipe into .bfl/approved_contracts.json
bfl-local approve --settings myproj.settings --pythonpath . \
  --incident-json incident.json --decisions-json decisions.json --approve

# 4. Generate a regression or reproduce test locally
bfl-local generate --settings myproj.settings --pythonpath . \
  --incident-json incident.json --store .bfl/approved_contracts.json --mode regression

# 5. Run and classify locally (add --bootstrap-django if pytest-django is not installed)
bfl-local verify --settings myproj.settings --pythonpath . \
  --incident-json incident.json --store .bfl/approved_contracts.json \
  --phase fixed --no-submit
```

## Configuration

- Pass `--settings <module>` (or set `DJANGO_SETTINGS_MODULE`) and repeatable `--pythonpath <dir>` flags when your project uses a nested layout (for example, `backend/`).
- Applications with custom fixture builders, rollback hooks, context placeholders, model exception allowlists, or fixture error markers can pass `--workflow-config your_module:YOUR_WORKFLOW_CONFIG` pointing to a `bfl_local.models.WorkflowConfig` instance.
- Without `--workflow-config`, `bfl-local` uses `DEFAULT_WORKFLOW_CONFIG` (`fixture_key='no_fixture'`, optional `requires_db=false`, synthetic PNG `multipart_upload`, zero benchmark assumptions).
- To submit verification summaries to BFL (omitting `--no-submit` or passing `--incident-id <id>`), configure `BFL_INGEST_URL` and `BFL_API_KEY` through environment variables (or `settings.BFL`) with `bfl-sdk` installed.

## How It Works Locally

- **Never executes code from JSON recipes.** Approved recipes are strictly validated against allowlists and reject duplicate JSON keys, control characters, unsafe imports, and secret-like literals.
- **No external upload of source code.** Only small structured verification summaries (status, phase, failure category, SHA-256 hash) are ever sent when submitting to BFL.
- **Optional database support.** Non-ORM recipes (`requires_db: false`) emit no `@pytest.mark.django_db` marker and do not require `pytest-django`'s `settings` fixture.
- **Zero-dependency synthetic PNG uploads.** `build_synthetic_png_upload()` generates valid in-memory PNG bytes with Python's standard library (`struct` + `zlib`).
- **Strict verification.** Uses structured `pytest` JUnit XML parsing rather than scanning stdout/stderr.

## Current Limitations

- Static analysis does not yet inspect method-local serializers, `parser_classes`, broad `try/except` blocks, tests outside Django's `BASE_DIR`, or external API mocking boundaries.
- Expected status codes, response schemas, and upload specs still require explicit developer decisions.
- Multipart upload generation currently supports a single synthetic solid-white PNG field.
- Projects without `pytest-django` must pass `--bootstrap-django` to `bfl-local verify` (and ensure `ALLOWED_HOSTS` permits `'testserver'`).
- Not yet published to PyPI.
