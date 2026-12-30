"""Standalone tests for bfl-local independence, validation, CLI, and verifier."""

from __future__ import annotations

import ast
from pathlib import Path
import subprocess
import sys

import pytest

from bfl_local.approved_store import (
    ApprovedStoreError,
    recipe_to_test_contract,
    validate_approved_recipe,
)
from bfl_local.cli import build_parser
from bfl_local.models import (
    DEFAULT_WORKFLOW_CONFIG,
    SAFE_EXCEPTION_IMPORTS,
)
from bfl_local.runtime import build_synthetic_png_upload
from bfl_local.verifier import (
    classify_pytest_outcome,
    classify_tooling_marker,
    parse_junit_result,
)

PKG_ROOT = Path(__file__).resolve().parents[1] / 'bfl_local'
FORBIDDEN_TOKENS = (
    'shop_api',
    'regression_contracts',
    'order-empty-no-discount',
    'sku-new-900',
    '__CTX_ORDER_ID__',
)


def test_package_contains_zero_benchmark_references():
    for py_file in sorted(PKG_ROOT.glob('*.py')):
        source = py_file.read_text(encoding='utf-8')
        for token in FORBIDDEN_TOKENS:
            assert token not in source, f'{token!r} found in {py_file.name}'


def test_package_imports_with_benchmark_blocked():
    script = (
        "import sys\n"
        "class _Block:\n"
        "    def find_spec(self, fullname, path, target=None):\n"
        "        for prefix in ('shop_api', 'regression_contracts'):\n"
        "            if fullname == prefix or fullname.startswith(prefix + '.'):\n"
        "                raise ImportError(f'blocked {fullname}')\n"
        "        return None\n"
        "sys.meta_path.insert(0, _Block())\n"
        "import bfl_local\n"
        "from bfl_local import analyzer, draft_builder, models, runtime, approved_store, review_workflow, generator, verifier, cli\n"
        "print('OK')\n"
    )
    proc = subprocess.run(
        [sys.executable, '-c', script],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout
    assert proc.stdout.strip() == 'OK'


def test_cli_help_and_subcommands():
    parser = build_parser()
    for cmd in ('analyze', 'draft', 'approve', 'generate', 'verify'):
        args = parser.parse_args(
            [cmd, '--incident-json', 'x.json'] if cmd in ('draft', 'generate', 'verify')
            else [cmd, '--incident-json', 'x.json', '--decisions-json', 'd.json'] if cmd == 'approve'
            else [cmd]
        )
        assert args.command == cmd


def test_cli_help_works_without_django_installed():
    """Block Django and DRF imports and prove CLI help flags still exit 0."""
    for argv in (['--help'], ['analyze', '--help'], ['draft', '--help'], ['approve', '--help'], ['generate', '--help'], ['verify', '--help']):
        script = (
            "import sys\n"
            "class _BlockDjango:\n"
            "    def find_spec(self, fullname, path, target=None):\n"
            "        for prefix in ('django', 'rest_framework', 'bfl_sdk'):\n"
            "            if fullname == prefix or fullname.startswith(prefix + '.'):\n"
            "                raise ImportError(f'blocked {fullname}')\n"
            "        return None\n"
            "sys.meta_path.insert(0, _BlockDjango())\n"
            "from bfl_local.cli import main\n"
            f"main({argv!r})\n"
        )
        proc = subprocess.run(
            [sys.executable, '-c', script],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f'{argv}: {proc.stderr}\n{proc.stdout}'
        assert 'usage:' in proc.stdout.lower()


def test_multipart_non_db_recipe_and_runtime_helper():
    recipe = {
        'contract_id': 'upload-check',
        'match': {'method': 'POST', 'route': 'api/upload/', 'exception_type': 'DecompressionBombError'},
        'url_name': 'upload',
        'fixture_key': 'no_fixture',
        'requires_db': False,
        'uses_transaction': False,
        'request_method': 'post',
        'query_params': [],
        'json_body': None,
        'multipart_upload': {
            'field_name': 'image',
            'filename': 'synthetic.png',
            'kind': 'synthetic_png',
            'width': 2,
            'height': 2,
        },
        'pre_fix_exception_import': 'from PIL.Image import DecompressionBombError',
        'pre_fix_exception_name': 'DecompressionBombError',
        'expected_status': 400,
        'expected_json_template': None,
        'verify_no_partial_db': False,
        'absent_skus': [],
        'preserved_sku': None,
        'response_mode': 'exception',
        'forbidden_response_patterns': [],
        'provenance': {},
    }
    assert 'from PIL.Image import DecompressionBombError' in SAFE_EXCEPTION_IMPORTS
    norm = validate_approved_recipe(recipe, workflow_config=DEFAULT_WORKFLOW_CONFIG)
    contract = recipe_to_test_contract(norm, workflow_config=DEFAULT_WORKFLOW_CONFIG)
    assert contract.requires_db is False
    assert contract.multipart_upload['kind'] == 'synthetic_png'

    with pytest.raises(ApprovedStoreError):
        validate_approved_recipe({**recipe, 'uses_transaction': True})

    with pytest.raises(ApprovedStoreError):
        validate_approved_recipe(
            {**recipe, 'pre_fix_exception_import': 'from PIL.Image import open', 'pre_fix_exception_name': 'open'}
        )

    assert DEFAULT_WORKFLOW_CONFIG.runtime_import.startswith('from bfl_local.runtime import ')
    # Test pure-stdlib PNG bytes without needing Django installed.
    from bfl_local.runtime import _encode_white_rgb_png

    data = _encode_white_rgb_png(2, 2)
    assert data.startswith(b'\x89PNG\r\n\x1a\n')


def test_verifier_structured_junit_and_no_implicit_benchmark_markers():
    assert classify_tooling_marker('expected order-empty-no-discount') is None
    assert classify_tooling_marker('expected sku-new-900') is None
    assert (
        classify_tooling_marker(
            'expected custom-fixture',
            extra_fixture_markers=('expected custom-fixture',),
        )
        == 'fixture_error'
    )

    xml = (
        '<testsuites><testsuite><testcase name="t">'
        '<failure message="ZeroDivisionError: division by zero">tb</failure>'
        '</testcase></testsuite></testsuites>'
    )
    parsed = parse_junit_result(xml)
    assert parsed['valid'] is True
    assert parsed['exception_class'] == 'ZeroDivisionError'

    res, cat, _ = classify_pytest_outcome(
        'reintroduced',
        1,
        'out',
        generator_mode='regression',
        expected_exception='ZeroDivisionError',
        junit_xml=xml,
    )
    assert (res, cat) == ('passed', 'original_bug')

    res_wrong, cat_wrong, _ = classify_pytest_outcome(
        'reintroduced',
        1,
        'out',
        generator_mode='regression',
        expected_exception='KeyError',
        junit_xml=xml,
    )
    assert (res_wrong, cat_wrong) == ('failed', 'unexpected_exception')


def test_project_config_validation_and_precedence(tmp_path):
    from bfl_local.cli import ProjectConfigError, _resolve_options, load_project_config

    assert load_project_config(tmp_path / 'missing.json') == {}
    with pytest.raises(ProjectConfigError, match='not found'):
        load_project_config(tmp_path / 'missing.json', explicit=True)

    cfg_path = tmp_path / 'config.json'
    cfg_path.write_text(
        '{"settings": "config.settings", "pythonpath": [".", "backend"], '
        '"base_dir": "backend", "store": ".bfl/custom.json", '
        '"out_dir": "tests_gen", "bootstrap_django": true, '
        '"workflow_config": "my_app.bfl:CFG"}',
        encoding='utf-8',
    )
    loaded = load_project_config(cfg_path, explicit=True)
    assert loaded['settings'] == 'config.settings'
    assert loaded['pythonpath'] == ['.', 'backend']
    assert loaded['bootstrap_django'] is True

    # CLI flags override config defaults.
    parser = build_parser()
    args_cfg = parser.parse_args(['verify', '--config', str(cfg_path), '--incident-id', '7'])
    resolved = _resolve_options(args_cfg)
    assert resolved['settings'] == 'config.settings'
    assert resolved['pythonpath'] == ['.', 'backend']
    assert resolved['store'] == '.bfl/custom.json'
    assert resolved['out_dir'] == 'tests_gen'
    assert resolved['bootstrap_django'] is True
    assert resolved['workflow_config'] == 'my_app.bfl:CFG'

    args_override = parser.parse_args(
        [
            'verify',
            '--config',
            str(cfg_path),
            '--incident-id',
            '7',
            '--settings',
            'override.settings',
            '--pythonpath',
            'src',
            '--store',
            'alt.json',
            '--out-dir',
            'alt_out',
        ]
    )
    resolved_ov = _resolve_options(args_override)
    assert resolved_ov['settings'] == 'override.settings'
    assert resolved_ov['pythonpath'] == ['src']
    assert resolved_ov['store'] == 'alt.json'
    assert resolved_ov['out_dir'] == 'alt_out'

    # Reject unknown keys, credential keys, duplicate keys, and bad types.
    for bad_json, pattern in (
        ('{"unknown": 1}', 'Unknown config key'),
        ('{"api_key": "secret"}', 'not allowed'),
        ('{"bfl_ingest_url": "http://x"}', 'not allowed'),
        ('{"secret": "x"}', 'not allowed'),
        ('{"settings": "a", "settings": "b"}', 'Duplicate JSON key'),
        ('{"pythonpath": "not-a-list"}', 'list of strings'),
        ('{"bootstrap_django": "yes"}', 'boolean'),
        ('{"workflow_config": "missing_colon"}', 'module.path:ATTR_NAME'),
        ('[]', 'JSON object'),
    ):
        bad_file = tmp_path / 'bad.json'
        bad_file.write_text(bad_json, encoding='utf-8')
        with pytest.raises(ProjectConfigError, match=pattern):
            load_project_config(bad_file, explicit=True)


def test_cli_incident_id_and_missing_sdk_message(monkeypatch):
    from bfl_local import cli

    parser = build_parser()
    for cmd in ('draft', 'approve', 'generate', 'verify'):
        extra = ['--decisions-json', 'd.json'] if cmd == 'approve' else []
        parsed = parser.parse_args([cmd, '--incident-id', '42', *extra])
        assert parsed.incident_id == 42
        assert parsed.incident_json is None

    class FakeClient:
        def __init__(self, result):
            self._result = result

        def fetch_project_incident(self, incident_id):
            return self._result

    data, _ = cli._fetch_incident_from_bfl(
        42,
        client=FakeClient((200, {'id': 42, 'method': 'POST', 'route': 'api/x/', 'exception_type': 'ValueError'}, '')),
    )
    assert data['id'] == 42

    with pytest.raises(SystemExit, match='unexpected incident ID'):
        cli._fetch_incident_from_bfl(
            42,
            client=FakeClient((200, {'id': 99}, '')),
        )
    with pytest.raises(SystemExit, match='positive integer'):
        cli._fetch_incident_from_bfl(0, client=FakeClient((200, {}, '')))
    with pytest.raises(SystemExit, match='failed to fetch incident #42'):
        cli._fetch_incident_from_bfl(42, client=FakeClient((404, None, 'http_404')))

    # Prove missing bfl_sdk produces a clear installation instruction.
    script = (
        "import sys\n"
        "class _BlockSDK:\n"
        "    def find_spec(self, fullname, path, target=None):\n"
        "        if fullname == 'bfl_sdk' or fullname.startswith('bfl_sdk.'):\n"
        "            raise ImportError('no bfl_sdk')\n"
        "        return None\n"
        "sys.meta_path.insert(0, _BlockSDK())\n"
        "import types\n"
        "fake_conf = types.ModuleType('django.conf')\n"
        "fake_conf.settings = types.SimpleNamespace(BFL={})\n"
        "fake_django = types.ModuleType('django')\n"
        "sys.modules['django'] = fake_django\n"
        "sys.modules['django.conf'] = fake_conf\n"
        "from bfl_local.cli import _build_sdk_client\n"
        "try:\n"
        "    _build_sdk_client()\n"
        "except SystemExit as exc:\n"
        "    print(exc)\n"
        "    assert 'bfl-sdk' in str(exc) and 'pip install' in str(exc)\n"
    )
    proc = subprocess.run([sys.executable, '-c', script], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stderr + proc.stdout


def test_pre_fix_status_code_validation_generation_and_verifier():
    from bfl_local.generator import _render_test_code, validate_generated_test_code

    base = {
        'contract_id': 'ledger-missing-key',
        'match': {'method': 'POST', 'route': 'api/ledgers/process/', 'exception_type': 'ValueError'},
        'url_name': 'process-ledger',
        'fixture_key': 'no_fixture',
        'requires_db': False,
        'uses_transaction': False,
        'request_method': 'post',
        'query_params': [],
        'json_body': None,
        'multipart_upload': {
            'field_name': 'image',
            'filename': 'synthetic.png',
            'kind': 'synthetic_png',
            'width': 2,
            'height': 2,
        },
        'pre_fix_exception_import': '',
        'pre_fix_exception_name': '',
        'expected_status': 502,
        'pre_fix_status_code': 422,
        'expected_json_template': None,
        'verify_no_partial_db': False,
        'absent_skus': [],
        'preserved_sku': None,
        'response_mode': 'drf_response',
        'forbidden_response_patterns': [r'GEMINI_API_KEY|\.env'],
        'provenance': {},
    }
    norm = validate_approved_recipe(base, workflow_config=DEFAULT_WORKFLOW_CONFIG)
    assert norm['pre_fix_status_code'] == 422
    contract = recipe_to_test_contract(norm, workflow_config=DEFAULT_WORKFLOW_CONFIG)
    inc = {'id': 101, 'request_id': '44444444-4444-4444-8444-444444444444', 'method': 'POST', 'route': 'api/ledgers/process/', 'exception_type': 'ValueError'}

    repro_code = _render_test_code(contract, inc, 'reproduce', DEFAULT_WORKFLOW_CONFIG)
    reg_code = _render_test_code(contract, inc, 'regression', DEFAULT_WORKFLOW_CONFIG)
    validate_generated_test_code(repro_code, contract, 'reproduce')
    validate_generated_test_code(reg_code, contract, 'regression')
    assert 'assert response.status_code == 422' in repro_code
    assert 'assert re.search(' in repro_code
    assert 'assert response.status_code == 502' in reg_code
    assert 'assert not re.search(' in reg_code

    # Reject pre_fix_status_code on exception mode or invalid ints.
    with pytest.raises(ApprovedStoreError, match='drf_response'):
        validate_approved_recipe({**base, 'response_mode': 'exception', 'forbidden_response_patterns': []})
    for bad_status in (True, 99, 600, '422'):
        with pytest.raises(ApprovedStoreError):
            validate_approved_recipe({**base, 'pre_fix_status_code': bad_status})

    # Verifier accepts exact 422 == 502 status regression and rejects unrelated 404 == 502.
    xml_expected = (
        '<testsuites><testsuite><testcase name="t">'
        '<failure message="AssertionError: assert 422 == 502">tb</failure>'
        '</testcase></testsuite></testsuites>'
    )
    assert classify_pytest_outcome(
        'reintroduced', 1, 'out',
        generator_mode='regression',
        response_mode='drf_response',
        forbidden_patterns=(r'GEMINI_API_KEY|\.env',),
        pre_fix_status_code=422,
        expected_status=502,
        junit_xml=xml_expected,
    )[:2] == ('passed', 'original_bug')

    xml_wrong = (
        '<testsuites><testsuite><testcase name="t">'
        '<failure message="AssertionError: assert 404 == 502">tb</failure>'
        '</testcase></testsuite></testsuites>'
    )
    assert classify_pytest_outcome(
        'reintroduced', 1, 'out',
        generator_mode='regression',
        response_mode='drf_response',
        forbidden_patterns=(r'GEMINI_API_KEY|\.env',),
        pre_fix_status_code=422,
        expected_status=502,
        junit_xml=xml_wrong,
    )[:2] == ('failed', 'assertion_failure')


def test_function_view_http_method_detection():
    import ast
    from bfl_local.analyzer import _resolve_function_methods

    def _parse_func(src: str):
        tree = ast.parse(src)
        return tree.body[0]

    def dummy(request):
        return None

    # Unrestricted Django FBVs (including auth-wrapped) default to GET.
    assert _resolve_function_methods(
        _parse_func('def like_listing_view(request, id):\n    pass\n'),
        dummy,
    ) == ['GET']
    assert _resolve_function_methods(
        _parse_func('@login_required\ndef like_listing_view(request, id):\n    pass\n'),
        dummy,
    ) == ['GET']

    # Explicit Django method decorators are respected accurately.
    assert _resolve_function_methods(
        _parse_func('@require_POST\ndef submit(request):\n    pass\n'),
        dummy,
    ) == ['POST']
    assert _resolve_function_methods(
        _parse_func('@login_required\n@http.require_GET\ndef detail(request):\n    pass\n'),
        dummy,
    ) == ['GET']
    assert _resolve_function_methods(
        _parse_func('@require_safe\ndef safe_view(request):\n    pass\n'),
        dummy,
    ) == ['GET']
    assert _resolve_function_methods(
        _parse_func('@require_http_methods(["POST", "PUT", "HEAD"])\ndef mutate(request):\n    pass\n'),
        dummy,
    ) == ['POST', 'PUT']

    # Dynamic or contradictory restrictions stay UNKNOWN instead of falsely defaulting to GET.
    assert _resolve_function_methods(
        _parse_func('@require_http_methods(ALLOWED_METHODS)\ndef dyn(request):\n    pass\n'),
        dummy,
    ) == ['UNKNOWN']
    assert _resolve_function_methods(
        _parse_func('@require_http_methods(["OPTIONS"])\ndef opt(request):\n    pass\n'),
        dummy,
    ) == ['UNKNOWN']
    assert _resolve_function_methods(
        _parse_func('@require_GET\n@require_POST\ndef impossible(request):\n    pass\n'),
        dummy,
    ) == ['UNKNOWN']

    # Missing AST source or non-callable callback stays UNKNOWN.
    assert _resolve_function_methods(None, dummy) == ['UNKNOWN']
    assert _resolve_function_methods(
        _parse_func('def v(request):\n    pass\n'),
        object(),
    ) == ['UNKNOWN']
