"""Standalone CLI entry point (`bfl-local`) for host Django applications.

All analysis, recipe approval, test generation, and pytest execution run
strictly on the local machine. Optional BFL server interaction uses `bfl-sdk`
lazily and transmits only minimal incident metadata or verification summaries.
"""

from __future__ import annotations

import argparse
import importlib
import json
import os
from pathlib import Path
import sys
from typing import Any

from .models import (
    DEFAULT_WORKFLOW_CONFIG,
    WorkflowConfig,
    is_allowed_exception_mapping,
)

DEFAULT_APPROVED_STORE_PATH = Path('.bfl/approved_contracts.json')
DEFAULT_PYTEST_TIMEOUT = 60
GENERATOR_VERSION = '1.0'


def _setup_django(settings_module: str | None, extra_paths: list[str] | None) -> None:
    for entry in reversed(extra_paths or ()):
        resolved = str(Path(entry).resolve())
        if resolved not in sys.path:
            sys.path.insert(0, resolved)
    if settings_module:
        os.environ['DJANGO_SETTINGS_MODULE'] = settings_module
    if not os.environ.get('DJANGO_SETTINGS_MODULE'):
        raise SystemExit(
            'error: set DJANGO_SETTINGS_MODULE or pass --settings <module>.'
        )
    import django

    django.setup()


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


def _add_django_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        '--settings',
        default=None,
        help='Django settings module (defaults to DJANGO_SETTINGS_MODULE).',
    )
    parser.add_argument(
        '--pythonpath',
        action='append',
        default=[],
        help='Additional local directory to prepend to sys.path (repeatable).',
    )
    parser.add_argument(
        '--base-dir',
        default=None,
        help='Application root directory to inspect (defaults to Django BASE_DIR).',
    )


def _cmd_analyze(args: argparse.Namespace) -> int:
    from .analyzer import analyze_django_app, format_analysis_summary

    _setup_django(args.settings, args.pythonpath)
    report = analyze_django_app(base_dir=args.base_dir)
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

    _setup_django(args.settings, args.pythonpath)
    incident = _read_json_file(args.incident_json, 'Incident')
    try:
        draft = build_draft_contract(incident, base_dir=args.base_dir)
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

    _setup_django(args.settings, args.pythonpath)
    config = _load_workflow_config(args.workflow_config)
    incident = _read_json_file(args.incident_json, 'Incident')
    decisions = _read_json_file(args.decisions_json, 'Decisions')
    store_path = Path(args.store)

    try:
        store = load_approved_store(store_path, workflow_config=config)
        draft = build_draft_contract(incident, base_dir=args.base_dir)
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

    _setup_django(args.settings, args.pythonpath)
    config = _load_workflow_config(args.workflow_config)
    incident = _read_json_file(args.incident_json, 'Incident')

    try:
        contracts = load_approved_contracts_by_key(
            args.store,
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

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    target = out_dir / generated.filename
    target.write_text(generated.code, encoding='utf-8')
    print(f"Generated {generated.mode} test for '{generated.contract_id}': {target}")
    return 0


def _build_sdk_client():
    from django.conf import settings
    from bfl_sdk.client import BFLClient
    from bfl_sdk.config import BFLConfig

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


def _cmd_verify(args: argparse.Namespace) -> int:
    from .approved_store import ApprovedStoreError, load_approved_contracts_by_key
    from .generator import (
        ContractNotFoundError,
        GeneratedTestValidationError,
        InvalidIncidentMetadataError,
        generate_test_for_incident,
        match_contract,
        validate_incident_metadata,
    )
    from .verifier import (
        classify_pytest_outcome,
        run_local_pytest,
        safe_summary,
        sha256_text,
    )

    _setup_django(args.settings, args.pythonpath)
    config = _load_workflow_config(args.workflow_config)
    submit = not args.no_submit
    client = None

    if args.incident_json:
        raw_incident = _read_json_file(args.incident_json, 'Incident')
        incident_id = raw_incident.get('id')
        if submit:
            if not isinstance(incident_id, int) or isinstance(incident_id, bool):
                print('error: incident JSON must include an integer id when submitting.', file=sys.stderr)
                return 2
            client = _build_sdk_client()
    else:
        incident_id = args.incident_id
        client = _build_sdk_client()
        status_code, raw_incident, fetch_err = client.fetch_project_incident(incident_id)
        if fetch_err or status_code != 200 or not isinstance(raw_incident, dict):
            print(
                f'error: failed to fetch incident #{incident_id} '
                f'(status={status_code}, reason={fetch_err or "unexpected_response"}).',
                file=sys.stderr,
            )
            return 2

    try:
        validated = validate_incident_metadata(raw_incident)
        contracts = load_approved_contracts_by_key(
            args.store,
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

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    target = out_dir / generated.filename
    target.write_text(generated.code, encoding='utf-8')
    test_sha256 = sha256_text(generated.code)

    env_overrides: dict[str, str] = {}
    if args.pythonpath:
        existing = os.environ.get('PYTHONPATH', '')
        parts = [str(Path(p).resolve()) for p in args.pythonpath]
        if existing:
            parts.append(existing)
        env_overrides['PYTHONPATH'] = os.pathsep.join(parts)
    if args.settings:
        env_overrides['DJANGO_SETTINGS_MODULE'] = args.settings

    exit_code, output, junit_xml = run_local_pytest(
        target,
        timeout_seconds=args.timeout,
        env_overrides=env_overrides or None,
        bootstrap_django=args.bootstrap_django,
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
    _add_django_args(p_analyze)
    p_analyze.add_argument('--format', choices=('text', 'json'), default='text')
    p_analyze.add_argument('--output', default=None)
    p_analyze.add_argument('--force', action='store_true')
    p_analyze.set_defaults(func=_cmd_analyze)

    p_draft = sub.add_parser('draft', help='Build an incident-guided draft recipe.')
    _add_django_args(p_draft)
    p_draft.add_argument('--incident-json', required=True)
    p_draft.add_argument('--format', choices=('text', 'json'), default='text')
    p_draft.set_defaults(func=_cmd_draft)

    p_approve = sub.add_parser('approve', help='Review and approve a recipe into JSON storage.')
    _add_django_args(p_approve)
    p_approve.add_argument('--incident-json', required=True)
    p_approve.add_argument('--decisions-json', required=True)
    p_approve.add_argument('--store', default=str(DEFAULT_APPROVED_STORE_PATH))
    p_approve.add_argument('--approve', action='store_true')
    p_approve.add_argument('--use-policies', action='store_true')
    p_approve.add_argument('--save-policies', action='store_true')
    p_approve.add_argument('--replace', action='store_true')
    p_approve.add_argument('--workflow-config', default=None)
    p_approve.set_defaults(func=_cmd_approve)

    p_gen = sub.add_parser('generate', help='Generate a pytest regression or reproduce test.')
    _add_django_args(p_gen)
    p_gen.add_argument('--incident-json', required=True)
    p_gen.add_argument('--store', default=str(DEFAULT_APPROVED_STORE_PATH))
    p_gen.add_argument('--mode', choices=('reproduce', 'regression'), default='regression')
    p_gen.add_argument('--out-dir', default='generated_tests')
    p_gen.add_argument('--workflow-config', default=None)
    p_gen.set_defaults(func=_cmd_generate)

    p_ver = sub.add_parser('verify', help='Generate, execute locally, and classify a pytest test.')
    _add_django_args(p_ver)
    src = p_ver.add_mutually_exclusive_group(required=True)
    src.add_argument('--incident-json')
    src.add_argument('--incident-id', type=int)
    p_ver.add_argument('--store', default=str(DEFAULT_APPROVED_STORE_PATH))
    p_ver.add_argument('--phase', choices=('reproduction', 'fixed', 'reintroduced'), default='reproduction')
    p_ver.add_argument('--out-dir', default='generated_tests')
    p_ver.add_argument('--timeout', type=int, default=DEFAULT_PYTEST_TIMEOUT)
    p_ver.add_argument('--no-submit', action='store_true')
    p_ver.add_argument('--bootstrap-django', action='store_true')
    p_ver.add_argument('--workflow-config', default=None)
    p_ver.set_defaults(func=_cmd_verify)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == '__main__':
    raise SystemExit(main())
