# bfl-local

Local Django static analyzer, incident-guided draft builder, approved JSON recipe workflow, deterministic `pytest` regression-test generator, and structured JUnit XML verifier for **Backend Failure Lens (BFL)**.

> **Status:** Version `0.1.2` prepared for release (MIT License). Previous release `v0.1.1` is published on GitHub Releases; not yet published on PyPI.

`bfl-local` is a standalone package independent from `bfl-sdk`. All source inspection, recipe approval, test generation, and test execution stay strictly on the developer's machine.

## Installation

> **Release status:** Version `0.1.2` is prepared for release under the MIT License (not yet published on PyPI).

### From release wheel files (recommended once released)

Install `bfl-local` by itself for offline workflows (`--incident-json` and `--no-submit`), or install both wheels together to enable `--incident-id` fetching and verification report submission:

```bash
# Offline workflow only (no bfl-sdk required)
pip install /path/to/bfl_local-0.1.2-py3-none-any.whl

# Full workflow with BFL server integration
pip install /path/to/bfl_sdk-0.1.0-py3-none-any.whl /path/to/bfl_local-0.1.2-py3-none-any.whl
```

Verify checksums against the published `SHA256SUMS.txt` before installing.

### Local development installation

```bash
pip install -e /path/to/bfl-local
# Optional, for --incident-id and verification report submission:
pip install -e /path/to/bfl-sdk
```

### Future PyPI installation

Once both packages are published to PyPI:

```bash
pip install bfl-local
# Or with optional SDK integration (bfl-sdk>=0.1.0,<0.2.0):
pip install "bfl-local[sdk]"
```

`bfl-local` declares zero mandatory runtime dependencies (`requires-python = ">=3.11"`). `bfl-local --help` and `<command> --help` work without Django installed; analysis, approval, generation, and verification commands require your host project's Django and `pytest` (Django REST Framework is optional for plain Django projects).

## Project Configuration (`.bfl/config.json`)

Create an optional `.bfl/config.json` (or pass `--config <path>`) to avoid repeating CLI flags:

```json
{
  "settings": "config.settings",
  "pythonpath": [".", "backend"],
  "base_dir": "backend",
  "store": ".bfl/approved_contracts.json",
  "out_dir": "generated_tests",
  "bootstrap_django": true
}
```

Optional key: `"workflow_config": "my_app.bfl:WORKFLOW_CONFIG"` pointing to a `bfl_local.models.WorkflowConfig` instance.

- **Precedence:** CLI flags override `.bfl/config.json`, which overrides built-in defaults.
- **Strict validation:** Rejects unknown keys, duplicate JSON keys, malformed types, and control characters.
- **No secrets allowed:** Keys such as `api_key`, `bfl_api_key`, `token`, `secret`, `password`, `url`, and `ingest_url` are rejected. Always configure `BFL_INGEST_URL` and `BFL_API_KEY` via environment variables.
- Without `.bfl/config.json`, all commands continue working using CLI flags and defaults.

## Environment Variables

Used only when fetching incidents (`--incident-id`) or submitting verification reports (omitting `--no-submit`):

- `BFL_INGEST_URL` — full ingestion URL (e.g., `http://127.0.0.1:8000/api/ingest/incidents/`)
- `BFL_API_KEY` — project API key (`bfl_pk_...`) from BFL's `create_project_key` command

If `bfl-sdk` is not installed when `--incident-id` or report submission is requested, `bfl-local` exits with a clear installation message.

## CLI Workflow (`--incident-id` or `--incident-json`)

With `.bfl/config.json`, `BFL_INGEST_URL`, and `BFL_API_KEY` set:

```bash
# 1. Read-only static analysis
bfl-local analyze

# 2. Incident-guided draft recipe (fetches minimal metadata from BFL)
bfl-local draft --incident-id 1

# 3. Review & approve a recipe into .bfl/approved_contracts.json
bfl-local approve --incident-id 1 --decisions-json decisions.json --approve

# 4. Generate a regression or reproduce test locally
bfl-local generate --incident-id 1 --mode regression

# 5. Run and verify locally (posts only a small summary unless --no-submit is passed)
bfl-local verify --incident-id 1 --phase reproduction
bfl-local verify --incident-id 1 --phase fixed
bfl-local verify --incident-id 1 --phase reintroduced
```

- `draft`, `approve`, `generate`, and `verify` accept either `--incident-id <id>` (fetches via `bfl-sdk`) or `--incident-json <path>` (offline/backward compatible).
- `approve` accepts explicit developer overrides including `response_mode` (`exception` or `drf_response`), `requires_db` (`true`/`false`), `test_client` (`auto`, `drf`, or `django`), `auth_mode` (`none`, `test_user`, or `fixture`), `auth_user_ctx_key`, declarative `path_kwargs`, synthetic PNG `multipart_upload`, and optional `pre_fix_status_code` for `drf_response` contracts where the buggy and fixed HTTP status codes differ.
- `verify` and `wizard` accept `--test-db sqlite` to run tests against an ephemeral in-memory SQLite settings shim without modifying host `settings.py`. Incompatible PostgreSQL-only model fields (such as `ArrayField` or `HStoreField`) are rejected loudly before running pytest.

### Guided Wizard (`bfl-local wizard`)

For common Django endpoints (including plain Django projects without DRF or a custom `WorkflowConfig`), `bfl-local wizard` guides recipe approval, generates both `reproduce` and `regression` tests, and runs the `reproduction` phase:

```bash
bfl-local wizard --incident-id 15 --test-db sqlite
```

- **Plain Django client auto-detection:** Selects `django.test.Client` when `rest_framework` is not installed (`test_client: "auto"`), preserving DRF `APIClient` when DRF is available.
- **Automatic login handling:** Detects `@login_required` and `LoginRequiredMixin` views and suggests `auth_mode: "test_user"`, emitting `client.force_login(create_test_user())` with an unusable password. Custom user models with required fields other than `email` fail loudly with guidance to use a custom `WorkflowConfig`.
- **Declarative path parameters:** Supports validated `path_kwargs` literals in approved recipes and infers `not-a-uuid` when a `<str:param>` route targets a model with a `UUIDField` primary key and raises `ValidationError`.
- **Non-interactive flags:** Supports `--yes`, `--expected-status`, `--replace`, and `--no-submit` for scripted or offline runs.

## Verification Phases

- **`reproduction` (`mode='reproduce'`):** Runs against the buggy code. Confirms the original exception (or original `drf_response` status and forbidden pattern) actually reproduces. Enforces exact route matching.
- **`fixed` (`mode='regression'`):** Runs against the patched code. Confirms the corrected `expected_status`, absence of forbidden patterns, and any approved assertions pass.
- **`reintroduced` (`mode='regression'`):** Runs the exact same `regression` test file against reintroduced buggy code. Uses structured `pytest` JUnit XML parsing to confirm the exact expected exception, forbidden-pattern failure, or `pre_fix_status_code == expected_status` mismatch — never accepting unrelated errors.

### Invalid-UUID URL Generation & Route Tightening

- When a route uses `<uuid:param>` and `path_kwargs[param]` is intentionally not a valid lowercase Django UUID, the generator emits a URL-encoded concrete literal path (rejecting traversal segments `.` / `..`, missing/extra keys, control characters, and `//` prefixes) so requests reach Django's URL resolver instead of failing with `NoReverseMatch`. Valid UUIDs and `<str:param>` routes keep using `reverse()`.
- During **`regression` verification for `ValidationError` incidents only**, `verify_contract_url()` allows strict unidirectional `<str:name>` → `<uuid:name>` converter tightening when all literal segments, segment counts, trailing slashes, parameter names, and parameter order remain identical. Accepted tightening is announced visibly on `stderr` and noted in the generated test header. `reproduction` mode and all unrelated route changes continue failing as route drift.

## Real-World Validation Summary

- Verified end-to-end against `Cars-Automax` (plain Django, no DRF, `@login_required` view, `GET listing/<str:id>/like/`, Incident #15, `ValidationError`) via `bfl-local wizard --incident-id 15 --test-db sqlite` and `bfl-local verify` with view-level HTTP 404 handling:
  - `reproduction`: `passed` (`original_bug`, confirmed `ValidationError`).
  - `fixed`: `passed` (`none`, HTTP `404`).
  - `reintroduced`: `passed` (`original_bug`, detected returning `ValidationError` with the same regression test SHA-256).
- Strict `<str:name>` → `<uuid:name>` route tightening, invalid-UUID concrete URL generation, and PostgreSQL-only field rejection under `--test-db sqlite` are covered by the standalone `pytest` suite (`18 passed`).

## How It Works Locally & Security Boundaries

- **Never executes code from JSON recipes.** Approved recipes are strictly validated against allowlists and reject duplicate JSON keys, control characters, unsafe imports, and secret-like literals.
- **No source code leaves your machine.** Only small structured verification summaries (`contract_id`, `test_sha256`, `generator_version`, `phase`, `result`, `failure_category`, redacted `failure_summary`) are sent to BFL.
- **Optional database support.** Non-ORM recipes (`requires_db: false`) emit no `@pytest.mark.django_db` marker and do not require `pytest-django`'s `settings` fixture.
- **Zero-dependency synthetic PNG uploads.** `build_synthetic_png_upload()` creates valid in-memory PNG bytes with Python's standard library (`struct` + `zlib`).
- **Explicit exception allowlist.** Beyond `django.db`, `django.core.exceptions`, and `rest_framework.exceptions`, only explicitly allowlisted imports (currently `from PIL.Image import DecompressionBombError`) and host-injected model exceptions are accepted.

## Current Limitations

- Not published on PyPI yet (local wheel or editable install only).
- `bfl-local approve` requires `--decisions-json`; use `bfl-local wizard` for the guided interactive flow.
- In `bfl-local wizard`, `test_client` auto-selection checks whether `rest_framework` is importable; plain Django views inside a project with DRF installed may need explicit `"test_client": "django"` via `approve`.
- Static analysis does not yet inspect method-local serializers, `parser_classes`, broad `try/except` blocks, tests outside Django's `BASE_DIR`, or external API mocking boundaries.
- Expected status codes, response schemas, and upload specs still require explicit developer decisions.
- Multipart upload generation currently supports a single synthetic solid-white PNG field.
- Projects without `pytest-django` should set `"bootstrap_django": true` (or pass `--bootstrap-django`) and ensure `ALLOWED_HOSTS` permits `'testserver'` for DRF `APIClient`.
