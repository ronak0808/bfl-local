"""Standalone CLI entry point (`bfl-local`) for host Django applications.

All analysis, recipe approval, test generation, and pytest execution run
strictly on the local machine. Optional BFL server interaction uses `bfl-sdk`
lazily and transmits only minimal incident metadata or verification summaries.
"""

from __future__ import annotations

import argparse
import importlib
import importlib.util
import json
import os
from pathlib import Path
import re
import sys
from typing import Any

from .models import (
    DEFAULT_WORKFLOW_CONFIG,
    WorkflowConfig,
    is_allowed_exception_mapping,
)

DEFAULT_CONFIG_PATH = Path('.bfl/config.json')
DEFAULT_APPROVED_STORE_PATH = Path('.bfl/approved_contracts.json')
DEFAULT_OUT_DIR = 'generated_tests'
DEFAULT_PYTEST_TIMEOUT = 60
GENERATOR_VERSION = '1.0'

_CONTROL_CHARS_RE = re.compile(r'[\x00-\x1f\x7f]+')
_ALLOWED_CONFIG_KEYS = frozenset(
    {
        'settings',
        'pythonpath',
        'base_dir',
        'store',
        'out_dir',
        'bootstrap_django',
        'workflow_config',
    }
)
_CREDENTIAL_CONFIG_KEYS = frozenset(
    {
        'api_key',
        'bfl_api_key',
        'token',
        'secret',
        'password',
        'passwd',
        'authorization',
        'url',
        'bfl_url',
        'ingest_url',
        'bfl_ingest_url',
    }
)


class ProjectConfigError(ValueError):
    """Raised when .bfl/config.json is malformed or contains disallowed keys."""


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ProjectConfigError(f'Duplicate JSON key detected: {key!r}.')
        obj[key] = value
    return obj


def _validate_config_str(value: Any, key: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ProjectConfigError(f"Config '{key}' must be a non-empty string.")
    if _CONTROL_CHARS_RE.search(value):
        raise ProjectConfigError(f"Config '{key}' must not contain control characters.")
    return value.strip()


def load_project_config(
    config_path: str | Path | None = None,
    *,
    explicit: bool = False,
) -> dict[str, Any]:
    """Load and strictly validate optional .bfl/config.json defaults."""
    target = Path(config_path) if config_path is not None else DEFAULT_CONFIG_PATH
    if not target.exists():
        if explicit:
            raise ProjectConfigError(f'Configuration file not found: {target}')
        return {}

    try:
        raw_text = target.read_text(encoding='utf-8')
        data = json.loads(raw_text, object_pairs_hook=_reject_duplicate_json_keys)
    except ProjectConfigError:
        raise
    except (OSError, ValueError) as exc:
        raise ProjectConfigError(f'Unable to parse config JSON {target}: {exc}') from exc

    if not isinstance(data, dict):
        raise ProjectConfigError('Configuration root must be a JSON object.')

    for key in sorted(data.keys()):
        lowered = str(key).lower()
        if lowered in _CREDENTIAL_CONFIG_KEYS or any(
            marker in lowered for marker in ('api_key', 'secret', 'password', 'token')
        ):
            raise ProjectConfigError(
                f"Config key '{key}' is not allowed in {target}. "
                'Supply BFL URL and API key through environment variables '
                '(BFL_INGEST_URL, BFL_API_KEY) instead.'
            )
    unknown = sorted(set(data.keys()) - _ALLOWED_CONFIG_KEYS)
    if unknown:
        raise ProjectConfigError(
            f'Unknown config key(s): {unknown}. Allowed: {sorted(_ALLOWED_CONFIG_KEYS)}.'
        )

    validated: dict[str, Any] = {}
    for key in ('settings', 'base_dir', 'store', 'out_dir'):
        if key in data:
            validated[key] = _validate_config_str(data[key], key)

    if 'pythonpath' in data:
        raw_pp = data['pythonpath']
        if not isinstance(raw_pp, list) or not all(isinstance(p, str) for p in raw_pp):
            raise ProjectConfigError("Config 'pythonpath' must be a list of strings.")
        validated['pythonpath'] = [_validate_config_str(p, 'pythonpath') for p in raw_pp]

    if 'bootstrap_django' in data:
        raw_boot = data['bootstrap_django']
        if not isinstance(raw_boot, bool):
            raise ProjectConfigError("Config 'bootstrap_django' must be a boolean.")
        validated['bootstrap_django'] = raw_boot

    if 'workflow_config' in data:
        raw_wc = _validate_config_str(data['workflow_config'], 'workflow_config')
        if ':' not in raw_wc or not all(part.strip() for part in raw_wc.split(':', 1)):
            raise ProjectConfigError(
                "Config 'workflow_config' must be formatted as module.path:ATTR_NAME."
            )
        validated['workflow_config'] = raw_wc

    return validated


def _resolve_options(args: argparse.Namespace) -> dict[str, Any]:
    """Merge CLI flags over .bfl/config.json over built-in defaults."""
    explicit_cfg = getattr(args, 'config', None)
    try:
        file_cfg = load_project_config(explicit_cfg, explicit=explicit_cfg is not None)
    except ProjectConfigError as exc:
        raise SystemExit(f'error: {exc}') from exc

    cli_pythonpath = getattr(args, 'pythonpath', None) or []
    return {
        'settings': getattr(args, 'settings', None) or file_cfg.get('settings'),
        'pythonpath': cli_pythonpath if cli_pythonpath else list(file_cfg.get('pythonpath', ())),
        'base_dir': getattr(args, 'base_dir', None) or file_cfg.get('base_dir'),
        'store': getattr(args, 'store', None) or file_cfg.get('store') or str(DEFAULT_APPROVED_STORE_PATH),
        'out_dir': getattr(args, 'out_dir', None) or file_cfg.get('out_dir') or DEFAULT_OUT_DIR,
        'bootstrap_django': (
            args.bootstrap_django
            if getattr(args, 'bootstrap_django', None) is not None
            else bool(file_cfg.get('bootstrap_django', False))
        ),
        'workflow_config': getattr(args, 'workflow_config', None) or file_cfg.get('workflow_config'),
    }


def _setup_django(
    settings_module: str | None,
    extra_paths: list[str] | None,
    *,
    test_db: str = 'default',
) -> str:
    for entry in reversed(extra_paths or ()):
        resolved = str(Path(entry).resolve())
        if resolved not in sys.path:
            sys.path.insert(0, resolved)
    if settings_module:
        os.environ['DJANGO_SETTINGS_MODULE'] = settings_module
    orig_settings = os.environ.get('DJANGO_SETTINGS_MODULE')
    if not orig_settings:
        raise SystemExit(
            'error: set DJANGO_SETTINGS_MODULE, configure "settings" in .bfl/config.json, '
            'or pass --settings <module>.'
        )
    if test_db == 'sqlite':
        import atexit
        import shutil
        import tempfile

        from .verifier import write_sqlite_settings_shim

        shim_dir = tempfile.mkdtemp(prefix='bfl_settings_')
        atexit.register(shutil.rmtree, shim_dir, True)
        try:
            shim_module = write_sqlite_settings_shim(orig_settings, shim_dir)
        except ValueError as exc:
            raise SystemExit(f'error: {exc}') from exc
        if shim_dir not in sys.path:
            sys.path.insert(0, shim_dir)
        os.environ['DJANGO_SETTINGS_MODULE'] = shim_module
    import django

    django.setup()
    return orig_settings


def _load_workflow_config(spec: str | None) -> WorkflowConfig:
    if not spec:
        return DEFAULT_WORKFLOW_CONFIG
    if ':' not in spec:
        raise SystemExit(
            'error: --workflow-config must be formatted as module.path:ATTR_NAME.'
        )
    mod_name, attr_name = spec.split(':', 1)
    if not mod_name.strip() or not attr_name.strip():
        raise SystemExit(
            'error: --workflow-config must specify both module path and attribute name.'
        )
    mod = importlib.import_module(mod_name.strip())
    cfg = getattr(mod, attr_name.strip())
    if not isinstance(cfg, WorkflowConfig):
        raise SystemExit(
            f'error: {spec} is not a bfl_local.models.WorkflowConfig instance.'
        )
    return cfg


def _read_json_file(path_str: str, label: str) -> dict[str, Any]:
    path = Path(path_str)
    if not path.is_file():
        raise SystemExit(f'error: {label} file not found: {path}')
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError) as exc:
        raise SystemExit(f'error: unable to read valid JSON from {path}: {exc}') from exc
    if not isinstance(data, dict):
        raise SystemExit(f'error: {label} JSON root must be an object.')
    return data


def _build_sdk_client():
    from django.conf import settings

    try:
        from bfl_sdk.client import BFLClient
        from bfl_sdk.config import BFLConfig
    except ImportError as exc:
        raise SystemExit(
            'error: bfl-sdk is required to fetch incidents or submit verification reports. '
            'Install bfl-sdk>=0.1.0,<0.2.0 via pip install from a release wheel '
            '(or pip install -e /path/to/bfl-sdk for local development).'
        ) from exc

    raw_cfg = getattr(settings, 'BFL', {})
    if not isinstance(raw_cfg, dict):
        raise SystemExit('error: settings.BFL must be a dictionary.')
    cfg = BFLConfig.from_env(
        url=raw_cfg.get('url') or None,
        api_key=raw_cfg.get('api_key') or None,
        enabled=True,
        timeout=raw_cfg.get('timeout', 5.0),
        delivery_mode='sync',
    )
    if not cfg.url or not cfg.api_key:
        raise SystemExit(
            'error: BFL_INGEST_URL and BFL_API_KEY must be configured to talk to BFL.'
        )
    return BFLClient(cfg)


def _fetch_incident_from_bfl(incident_id: int, *, client=None) -> tuple[dict[str, Any], Any]:
    """Fetch minimal project-scoped incident metadata from BFL via bfl-sdk."""
    if isinstance(incident_id, bool) or not isinstance(incident_id, int) or incident_id <= 0:
        raise SystemExit('error: --incident-id must be a positive integer.')
    sdk_client = client if client is not None else _build_sdk_client()
    status_code, data, fetch_err = sdk_client.fetch_project_incident(incident_id)
    if fetch_err or status_code != 200 or not isinstance(data, dict):
        raise SystemExit(
            f'error: failed to fetch incident #{incident_id} '
            f'(status={status_code}, reason={fetch_err or "unexpected_response"}).'
        )
    if data.get('id') != incident_id:
        raise SystemExit('error: BFL returned an unexpected incident ID; aborting.')
    return data, sdk_client


def _load_incident_arg(args: argparse.Namespace) -> tuple[dict[str, Any], Any]:
    """Load incident metadata from --incident-json or fetch via --incident-id."""
    if getattr(args, 'incident_json', None):
        return _read_json_file(args.incident_json, 'Incident'), None
    return _fetch_incident_from_bfl(args.incident_id)


def _add_common_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        '--config',
        default=None,
        help='Optional path to project config JSON (defaults to .bfl/config.json).',
    )
    parser.add_argument(
        '--settings',
        default=None,
        help='Django settings module (defaults to config or DJANGO_SETTINGS_MODULE).',
    )
    parser.add_argument(
        '--pythonpath',
        action='append',
        default=None,
        help='Additional local directory to prepend to sys.path (repeatable).',
    )
    parser.add_argument(
        '--base-dir',
        default=None,
        help='Application root directory to inspect (defaults to config or Django BASE_DIR).',
    )


def _add_incident_source_args(parser: argparse.ArgumentParser) -> None:
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument(
        '--incident-json',
        help='Path to a local JSON file containing minimal incident metadata.',
    )
    src.add_argument(
        '--incident-id',
        type=int,
        help='Fetch minimal incident metadata from BFL using bfl-sdk.',
    )


def _cmd_analyze(args: argparse.Namespace) -> int:
    from .analyzer import analyze_django_app, format_analysis_summary

    opts = _resolve_options(args)
    _setup_django(opts['settings'], opts['pythonpath'])
    report = analyze_django_app(base_dir=opts['base_dir'])
    json_text = json.dumps(report, indent=2, sort_keys=True) + '\n'

    if args.output:
        out_path = Path(args.output)
        if out_path.exists() and not args.force:
            print(f'error: output file exists: {out_path}. Use --force to overwrite.', file=sys.stderr)
            return 2
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json_text, encoding='utf-8')

    if args.format == 'json':
        sys.stdout.write(json_text)
    else:
        print(format_analysis_summary(report))
        if args.output:
            print(f'\nWrote JSON analysis report to: {args.output}')
    return 0


def _cmd_draft(args: argparse.Namespace) -> int:
    from .draft_builder import (
        InvalidDraftIncidentError,
        build_draft_contract,
        format_draft_summary,
    )

    opts = _resolve_options(args)
    _setup_django(opts['settings'], opts['pythonpath'])
    incident, _ = _load_incident_arg(args)
    try:
        draft = build_draft_contract(incident, base_dir=opts['base_dir'])
    except InvalidDraftIncidentError as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 2

    if args.format == 'json':
        print(json.dumps(draft, indent=2, sort_keys=True))
    else:
        print(format_draft_summary(draft))
    return 0


def _cmd_approve(args: argparse.Namespace) -> int:
    from .approved_store import (
        ApprovedStoreError,
        load_approved_store,
        save_approved_contract,
    )
    from .draft_builder import InvalidDraftIncidentError, build_draft_contract
    from .generator import GeneratedTestValidationError
    from .review_workflow import assemble_approved_recipe

    opts = _resolve_options(args)
    _setup_django(opts['settings'], opts['pythonpath'])
    config = _load_workflow_config(opts['workflow_config'])
    incident, _ = _load_incident_arg(args)
    decisions = _read_json_file(args.decisions_json, 'Decisions')
    store_path = Path(opts['store'])

    try:
        store = load_approved_store(store_path, workflow_config=config)
        draft = build_draft_contract(incident, base_dir=opts['base_dir'])
        recipe, policies_to_save = assemble_approved_recipe(
            draft,
            decisions,
            existing_policies=store['policies'],
            use_policies=args.use_policies,
            workflow_config=config,
        )
    except (ApprovedStoreError, GeneratedTestValidationError, InvalidDraftIncidentError, ValueError) as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 2

    print(json.dumps(recipe, indent=2, sort_keys=True))
    if not args.approve:
        print('\nPreview only — pass --approve to persist to the store.')
        return 0

    try:
        save_approved_contract(
            recipe,
            path=store_path,
            policies=policies_to_save if args.save_policies else None,
            allow_replace=args.replace,
            workflow_config=config,
        )
    except ApprovedStoreError as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 2
    print(f"\nSaved approved recipe '{recipe['contract_id']}' to {store_path}")
    return 0


def _cmd_generate(args: argparse.Namespace) -> int:
    from .approved_store import ApprovedStoreError, load_approved_contracts_by_key
    from .generator import (
        ContractNotFoundError,
        GeneratedTestValidationError,
        InvalidIncidentMetadataError,
        generate_test_for_incident,
    )

    opts = _resolve_options(args)
    _setup_django(opts['settings'], opts['pythonpath'])
    config = _load_workflow_config(opts['workflow_config'])
    incident, _ = _load_incident_arg(args)

    try:
        contracts = load_approved_contracts_by_key(
            opts['store'],
            include_registry=False,
            workflow_config=config,
        )
        generated = generate_test_for_incident(
            incident,
            mode=args.mode,
            contracts=contracts,
            workflow_config=config,
        )
    except (ApprovedStoreError, ContractNotFoundError, GeneratedTestValidationError, InvalidIncidentMetadataError, ValueError) as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 2

    out_dir = Path(opts['out_dir'])
    out_dir.mkdir(parents=True, exist_ok=True)
    target = out_dir / generated.filename
    target.write_text(generated.code, encoding='utf-8')
    print(f"Generated {generated.mode} test for '{generated.contract_id}': {target}")
    return 0


def _infer_exception_import(exc_type: str) -> str:
    """Return a safe explicit import statement for known Django/DRF exceptions."""
    import builtins

    if hasattr(builtins, exc_type):
        return ''
    for mod_name in ('django.core.exceptions', 'django.db', 'rest_framework.exceptions'):
        try:
            mod = importlib.import_module(mod_name)
        except ImportError:
            continue
        if hasattr(mod, exc_type):
            return f'from {mod_name} import {exc_type}'
    return ''


def _prompt_with_default(prompt_text: str, default: str | None = None) -> str:
    suffix = f' [{default}]' if default not in (None, '') else ''
    raw = input(f'{prompt_text}{suffix}: ').strip()
    if not raw and default is not None:
        return default
    return raw


def _build_pytest_env(
    opts: dict[str, Any],
    *,
    settings_module: str | None = None,
) -> dict[str, str]:
    env_overrides: dict[str, str] = {}
    if opts['pythonpath']:
        existing = os.environ.get('PYTHONPATH', '')
        parts = [str(Path(p).resolve()) for p in opts['pythonpath']]
        if existing:
            parts.append(existing)
        env_overrides['PYTHONPATH'] = os.pathsep.join(parts)
    effective_settings = settings_module or opts['settings']
    if effective_settings:
        env_overrides['DJANGO_SETTINGS_MODULE'] = effective_settings
    return env_overrides


def _check_sqlite_or_error(test_db: str) -> int:
    if test_db != 'sqlite':
        return 0
    from .verifier import check_sqlite_compatibility

    incompatible = check_sqlite_compatibility()
    if incompatible:
        details = ', '.join(
            f"{item['model']}.{item['field']} ({item['type']})" for item in incompatible
        )
        print(
            f'error: --test-db sqlite is incompatible with PostgreSQL-only model field(s): {details}',
            file=sys.stderr,
        )
        return 2
    return 0


def _cmd_wizard(args: argparse.Namespace) -> int:
    from .approved_store import (
        ApprovedStoreError,
        load_approved_store,
        save_approved_contract,
    )
    from .draft_builder import InvalidDraftIncidentError, build_draft_contract
    from .generator import (
        GeneratedTestValidationError,
        generate_test_for_incident,
        validate_incident_metadata,
    )
    from .review_workflow import assemble_approved_recipe
    from .verifier import (
        classify_pytest_outcome,
        run_local_pytest,
        safe_summary,
        sha256_text,
    )

    opts = _resolve_options(args)
    orig_settings = _setup_django(opts['settings'], opts['pythonpath'], test_db=args.test_db)
    if _check_sqlite_or_error(args.test_db) != 0:
        return 2

    config = _load_workflow_config(opts['workflow_config'])
    submit = not args.no_submit
    raw_incident, client = _load_incident_arg(args)
    incident_id = raw_incident.get('id')
    if submit and client is None:
        if not isinstance(incident_id, int) or isinstance(incident_id, bool):
            print('error: incident JSON must include an integer id when submitting.', file=sys.stderr)
            return 2
        client = _build_sdk_client()

    try:
        validated = validate_incident_metadata(raw_incident)
        draft = build_draft_contract(validated, base_dir=opts['base_dir'])
    except (InvalidDraftIncidentError, ValueError) as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 2

    if not draft.get('match', {}).get('matched'):
        print(
            f"error: {draft.get('match', {}).get('reason') or 'Could not uniquely match endpoint.'}",
            file=sys.stderr,
        )
        return 2

    ep = draft['endpoint']
    repro = draft['reproduction_proposal']
    exc_type = validated['exception_type']
    response_mode = repro['response_mode']['value']
    requires_login = bool(ep.get('requires_login', {}).get('value', False))
    test_client = 'drf' if importlib.util.find_spec('rest_framework') is not None else 'django'
    path_converters = list(ep.get('path_converters', {}).get('value') or ())
    suggested_path_kwargs = (
        repro.get('path_params', {}).get('value', {}).get('values')
        if isinstance(repro.get('path_params', {}).get('value'), dict)
        else None
    )

    print('BFL Guided Wizard Summary')
    print(f"  Incident: #{validated['id']} {validated['method']} /{validated['route']} ({exc_type})")
    print(f"  Endpoint: {ep['view_name']['value']} | url_name={ep['url_name']['value']}")
    print(f"  Detected client: {test_client} | requires_login={requires_login} | test_db={args.test_db}")

    decisions: dict[str, Any] = {
        'fixture_key': 'no_fixture',
        'requires_db': True,
        'response_mode': response_mode,
        'test_client': test_client,
    }

    if response_mode == 'exception':
        exc_import = _infer_exception_import(exc_type)
        if exc_import:
            decisions['pre_fix_exception_import'] = exc_import
        decisions['pre_fix_exception_name'] = exc_type

    # Authentication mode (only prompt when login is required and interactive).
    default_auth_mode = 'test_user' if requires_login else 'none'
    if requires_login and not args.yes:
        auth_choice = _prompt_with_default(
            'Authentication mode (test_user/none)',
            default_auth_mode,
        ).lower()
        if auth_choice not in {'test_user', 'none'}:
            print(f"error: invalid auth_mode {auth_choice!r}; expected 'test_user' or 'none'.", file=sys.stderr)
            return 2
        decisions['auth_mode'] = auth_choice
    else:
        decisions['auth_mode'] = default_auth_mode

    # Path parameters (auto-suggest invalid UUID when inferred).
    if path_converters:
        if suggested_path_kwargs is not None:
            print(f'  Suggested path parameters: {json.dumps(suggested_path_kwargs)}')
            if args.yes:
                decisions['path_kwargs'] = dict(suggested_path_kwargs)
            else:
                raw_pk = _prompt_with_default(
                    'Path parameter JSON object',
                    json.dumps(suggested_path_kwargs),
                )
                try:
                    parsed_pk = json.loads(raw_pk)
                except ValueError as exc:
                    print(f'error: invalid JSON for path_kwargs: {exc}', file=sys.stderr)
                    return 2
                decisions['path_kwargs'] = parsed_pk
        elif args.yes:
            print(
                'error: route requires path parameters that could not be inferred; '
                'run interactively without --yes.',
                file=sys.stderr,
            )
            return 2
        else:
            conv_names = [c['name'] for c in path_converters]
            raw_pk = _prompt_with_default(
                f'Path parameter JSON object for {conv_names}',
                None,
            )
            try:
                decisions['path_kwargs'] = json.loads(raw_pk)
            except ValueError as exc:
                print(f'error: invalid JSON for path_kwargs: {exc}', file=sys.stderr)
                return 2

    # Write-endpoint JSON body.
    if validated['method'] in {'POST', 'PUT', 'PATCH'}:
        if args.yes:
            decisions['json_body'] = {}
        else:
            raw_body = _prompt_with_default('Request JSON body', '{}')
            try:
                decisions['json_body'] = json.loads(raw_body)
            except ValueError as exc:
                print(f'error: invalid JSON body: {exc}', file=sys.stderr)
                return 2

    # Expected post-fix HTTP status (developer decision).
    suggested_status: int | None = None
    if args.expected_status is not None:
        expected_status = args.expected_status
    else:
        if response_mode == 'drf_response' and repro.get('pre_fix_status_code', {}).get('value'):
            suggested_status = int(repro['pre_fix_status_code']['value'])
        elif exc_type in {'ValidationError', 'DoesNotExist'}:
            suggested_status = 404
        if args.yes:
            if suggested_status is None:
                print(
                    'error: expected_status could not be inferred; pass --expected-status '
                    'or run interactively without --yes.',
                    file=sys.stderr,
                )
                return 2
            expected_status = suggested_status
        else:
            default_status_str = str(suggested_status) if suggested_status is not None else None
            raw_status = _prompt_with_default('Expected post-fix HTTP status', default_status_str)
            try:
                expected_status = int(raw_status)
            except ValueError:
                print(f'error: expected status must be an integer (got {raw_status!r}).', file=sys.stderr)
                return 2
    decisions['expected_status'] = expected_status

    store_path = Path(opts['store'])
    try:
        store = load_approved_store(store_path, workflow_config=config)
        recipe, _ = assemble_approved_recipe(
            draft,
            decisions,
            existing_policies=store['policies'],
            use_policies=False,
            workflow_config=config,
        )
    except (ApprovedStoreError, GeneratedTestValidationError, InvalidDraftIncidentError, ValueError) as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 2

    if not args.yes:
        confirm = _prompt_with_default(
            f"Save recipe '{recipe['contract_id']}' and run reproduction test? (y/n)",
            'y',
        ).lower()
        if confirm not in {'y', 'yes'}:
            print('Cancelled — no recipe saved and no tests generated.')
            return 0

    try:
        save_approved_contract(
            recipe,
            path=store_path,
            allow_replace=args.replace,
            workflow_config=config,
        )
        contracts = {
            (
                recipe['match']['method'].upper(),
                recipe['match']['route'].lstrip('/'),
                recipe['match']['exception_type'],
            ): _recipe_to_contract(recipe, config)
        }
        repro_test = generate_test_for_incident(
            validated,
            mode='reproduce',
            contracts=contracts,
            workflow_config=config,
        )
        reg_test = generate_test_for_incident(
            validated,
            mode='regression',
            contracts=contracts,
            workflow_config=config,
        )
    except (ApprovedStoreError, GeneratedTestValidationError, ValueError) as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 2

    out_dir = Path(opts['out_dir'])
    out_dir.mkdir(parents=True, exist_ok=True)
    repro_path = out_dir / repro_test.filename
    reg_path = out_dir / reg_test.filename
    repro_path.write_text(repro_test.code, encoding='utf-8')
    reg_path.write_text(reg_test.code, encoding='utf-8')

    print(f"\nSaved approved recipe '{recipe['contract_id']}' to {store_path}")
    print(f'Generated reproduction test: {repro_path}')
    print(f'Generated regression test:   {reg_path}')

    contract = _recipe_to_contract(recipe, config)
    env_overrides = _build_pytest_env(opts, settings_module=orig_settings)
    exit_code, output, junit_xml = run_local_pytest(
        repro_path,
        timeout_seconds=args.timeout,
        env_overrides=env_overrides or None,
        bootstrap_django=opts['bootstrap_django'],
        test_db=args.test_db,
    )
    if exit_code is None:
        result, category, summary = 'blocked', 'timeout', safe_summary(output)
    else:
        result, category, summary = classify_pytest_outcome(
            'reproduction',
            exit_code,
            output,
            generator_mode='reproduce',
            response_mode=contract.response_mode,
            expected_exception=contract.pre_fix_exception_name or validated['exception_type'],
            junit_xml=junit_xml,
            forbidden_patterns=contract.forbidden_response_patterns,
            extra_fixture_markers=config.fixture_error_markers,
            pre_fix_status_code=contract.pre_fix_status_code,
            expected_status=contract.expected_status,
        )

    payload = {
        'contract_id': repro_test.contract_id,
        'test_sha256': sha256_text(repro_test.code),
        'generator_version': GENERATOR_VERSION,
        'phase': 'reproduction',
        'result': result,
        'failure_category': category,
        'failure_summary': summary,
    }
    print('\nReproduction phase result:')
    print(json.dumps(payload, indent=2, sort_keys=True))

    if submit and client is not None:
        report_res = client.report_verification(incident_id, payload)
        if not report_res.sent:
            print(f'error: failed to submit report to BFL ({report_res.reason}).', file=sys.stderr)
            return 2

    db_flag = f' --test-db {args.test_db}' if args.test_db != 'default' else ''
    src_flag = (
        f'--incident-id {validated["id"]}'
        if args.incident_id is not None
        else f'--incident-json {args.incident_json}'
    )
    submit_flag = ' --no-submit' if args.no_submit else ''
    print('\nNext steps to verify all 3 phases:')
    print(f'  1. Fix the bug in your application, then run:')
    print(f'     bfl-local verify {src_flag} --phase fixed{db_flag}{submit_flag}')
    print(f'  2. Optionally reintroduce the bug to prove the test catches it:')
    print(f'     bfl-local verify {src_flag} --phase reintroduced{db_flag}{submit_flag}')
    return 0 if result == 'passed' else 1


def _recipe_to_contract(recipe: dict[str, Any], config: WorkflowConfig):
    from .approved_store import recipe_to_test_contract

    return recipe_to_test_contract(recipe, workflow_config=config)


def _cmd_verify(args: argparse.Namespace) -> int:
    from .approved_store import ApprovedStoreError, load_approved_contracts_by_key
    from .generator import (
        ContractNotFoundError,
        GeneratedTestValidationError,
        InvalidIncidentMetadataError,
        generate_test_for_incident,
        match_contract,
        normalize_route,
        validate_incident_metadata,
    )
    from .verifier import (
        classify_pytest_outcome,
        run_local_pytest,
        safe_summary,
        sha256_text,
    )

    opts = _resolve_options(args)
    orig_settings = _setup_django(opts['settings'], opts['pythonpath'], test_db=args.test_db)
    if _check_sqlite_or_error(args.test_db) != 0:
        return 2
    config = _load_workflow_config(opts['workflow_config'])
    submit = not args.no_submit
    raw_incident, client = _load_incident_arg(args)
    incident_id = raw_incident.get('id')
    if submit and client is None:
        if not isinstance(incident_id, int) or isinstance(incident_id, bool):
            print('error: incident JSON must include an integer id when submitting.', file=sys.stderr)
            return 2
        client = _build_sdk_client()

    try:
        validated = validate_incident_metadata(raw_incident)
        contracts = load_approved_contracts_by_key(
            opts['store'],
            include_registry=False,
            workflow_config=config,
        )
        contract, _ = match_contract(validated, contracts=contracts)
    except (ApprovedStoreError, ContractNotFoundError, InvalidIncidentMetadataError) as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 2

    generator_mode = 'reproduce' if args.phase == 'reproduction' else 'regression'
    expected_exception = contract.pre_fix_exception_name or ''
    if contract.response_mode == 'exception':
        exact_exc = expected_exception == validated['exception_type']
        model_exc = is_allowed_exception_mapping(
            contract.pre_fix_exception_import,
            expected_exception,
            validated['exception_type'],
            allowlist=config.model_exception_allowlist,
        )
        if not expected_exception or (not exact_exc and not model_exc):
            print('error: approved recipe expected exception does not match incident.', file=sys.stderr)
            return 2

    try:
        generated = generate_test_for_incident(
            validated,
            mode=generator_mode,
            contracts=contracts,
            workflow_config=config,
        )
    except (GeneratedTestValidationError, ValueError) as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 2

    saved_route = normalize_route(contract.match.route)
    if generated.effective_route and generated.effective_route != saved_route:
        print(
            f"note: accepted route tightening for '{generated.contract_id}': "
            f"'{saved_route}' -> '{generated.effective_route}'.",
            file=sys.stderr,
        )

    out_dir = Path(opts['out_dir'])
    out_dir.mkdir(parents=True, exist_ok=True)
    target = out_dir / generated.filename
    target.write_text(generated.code, encoding='utf-8')
    test_sha256 = sha256_text(generated.code)

    env_overrides = _build_pytest_env(opts, settings_module=orig_settings)

    exit_code, output, junit_xml = run_local_pytest(
        target,
        timeout_seconds=args.timeout,
        env_overrides=env_overrides or None,
        bootstrap_django=opts['bootstrap_django'],
        test_db=args.test_db,
    )
    if exit_code is None:
        result, category, summary = 'blocked', 'timeout', safe_summary(output)
    else:
        result, category, summary = classify_pytest_outcome(
            args.phase,
            exit_code,
            output,
            generator_mode=generator_mode,
            response_mode=contract.response_mode,
            expected_exception=expected_exception or validated['exception_type'],
            junit_xml=junit_xml,
            forbidden_patterns=contract.forbidden_response_patterns,
            extra_fixture_markers=config.fixture_error_markers,
            pre_fix_status_code=contract.pre_fix_status_code,
            expected_status=contract.expected_status,
        )

    payload = {
        'contract_id': generated.contract_id,
        'test_sha256': test_sha256,
        'generator_version': GENERATOR_VERSION,
        'phase': args.phase,
        'result': result,
        'failure_category': category,
        'failure_summary': summary,
    }
    print(json.dumps(payload, indent=2, sort_keys=True))

    if submit and client is not None:
        report_res = client.report_verification(incident_id, payload)
        if not report_res.sent:
            print(f'error: failed to submit report to BFL ({report_res.reason}).', file=sys.stderr)
            return 2

    return 0 if result == 'passed' else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog='bfl-local',
        description='Local Django analyzer, regression-test generator, and verifier for BFL.',
    )
    sub = parser.add_subparsers(dest='command', required=True)

    p_analyze = sub.add_parser('analyze', help='Run read-only static analysis of a Django app.')
    _add_common_args(p_analyze)
    p_analyze.add_argument('--format', choices=('text', 'json'), default='text')
    p_analyze.add_argument('--output', default=None)
    p_analyze.add_argument('--force', action='store_true')
    p_analyze.set_defaults(func=_cmd_analyze)

    p_draft = sub.add_parser('draft', help='Build an incident-guided draft recipe.')
    _add_common_args(p_draft)
    _add_incident_source_args(p_draft)
    p_draft.add_argument('--format', choices=('text', 'json'), default='text')
    p_draft.set_defaults(func=_cmd_draft)

    p_approve = sub.add_parser('approve', help='Review and approve a recipe into JSON storage.')
    _add_common_args(p_approve)
    _add_incident_source_args(p_approve)
    p_approve.add_argument('--decisions-json', required=True)
    p_approve.add_argument('--store', default=None)
    p_approve.add_argument('--approve', action='store_true')
    p_approve.add_argument('--use-policies', action='store_true')
    p_approve.add_argument('--save-policies', action='store_true')
    p_approve.add_argument('--replace', action='store_true')
    p_approve.add_argument('--workflow-config', default=None)
    p_approve.set_defaults(func=_cmd_approve)

    p_gen = sub.add_parser('generate', help='Generate a pytest regression or reproduce test.')
    _add_common_args(p_gen)
    _add_incident_source_args(p_gen)
    p_gen.add_argument('--store', default=None)
    p_gen.add_argument('--mode', choices=('reproduce', 'regression'), default='regression')
    p_gen.add_argument('--out-dir', default=None)
    p_gen.add_argument('--workflow-config', default=None)
    p_gen.set_defaults(func=_cmd_generate)

    p_ver = sub.add_parser('verify', help='Generate, execute locally, and classify a pytest test.')
    _add_common_args(p_ver)
    _add_incident_source_args(p_ver)
    p_ver.add_argument('--store', default=None)
    p_ver.add_argument('--phase', choices=('reproduction', 'fixed', 'reintroduced'), default='reproduction')
    p_ver.add_argument('--out-dir', default=None)
    p_ver.add_argument('--timeout', type=int, default=DEFAULT_PYTEST_TIMEOUT)
    p_ver.add_argument('--no-submit', action='store_true')
    p_ver.add_argument('--bootstrap-django', action='store_true', default=None)
    p_ver.add_argument('--workflow-config', default=None)
    p_ver.add_argument('--test-db', choices=('default', 'sqlite'), default='default')
    p_ver.set_defaults(func=_cmd_verify)

    p_wiz = sub.add_parser(
        'wizard',
        help='Guided flow to approve a recipe, generate tests, and run reproduction.',
    )
    _add_common_args(p_wiz)
    _add_incident_source_args(p_wiz)
    p_wiz.add_argument('--store', default=None)
    p_wiz.add_argument('--out-dir', default=None)
    p_wiz.add_argument('--timeout', type=int, default=DEFAULT_PYTEST_TIMEOUT)
    p_wiz.add_argument('--no-submit', action='store_true')
    p_wiz.add_argument('--bootstrap-django', action='store_true', default=None)
    p_wiz.add_argument('--workflow-config', default=None)
    p_wiz.add_argument('--test-db', choices=('default', 'sqlite'), default='default')
    p_wiz.add_argument('--expected-status', type=int, default=None)
    p_wiz.add_argument('--replace', action='store_true')
    p_wiz.add_argument('--yes', action='store_true')
    p_wiz.set_defaults(func=_cmd_wizard)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == '__main__':
    raise SystemExit(main())
