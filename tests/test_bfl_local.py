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
    for cmd in ('analyze', 'draft', 'approve', 'generate', 'verify', 'wizard'):
        args = parser.parse_args(
            [cmd, '--incident-json', 'x.json'] if cmd in ('draft', 'generate', 'verify', 'wizard')
            else [cmd, '--incident-json', 'x.json', '--decisions-json', 'd.json'] if cmd == 'approve'
            else [cmd]
        )
        assert args.command == cmd


def test_cli_help_works_without_django_installed():
    """Block Django and DRF imports and prove CLI help flags still exit 0."""
    for argv in (['--help'], ['analyze', '--help'], ['draft', '--help'], ['approve', '--help'], ['generate', '--help'], ['verify', '--help'], ['wizard', '--help']):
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


def test_plain_django_client_auto_detection_and_force_login(monkeypatch):
    import importlib.util
    from bfl_local.generator import (
        GeneratedTestValidationError,
        _render_test_code,
        _validate_contract_consistency,
        validate_generated_test_code,
    )
    from bfl_local.models import WorkflowConfig

    def _custom_fixture():
        return {'path_kwargs': {'id': 'not-a-uuid'}, 'user': object()}

    cfg = WorkflowConfig(
        fixture_builders={'invalid_listing_id_fixture': _custom_fixture},
        fixture_import='from test_fixtures import disable_bfl_reporting, run_fixture',
        fixture_fn='run_fixture',
    )

    # Cars-Automax Incident #15 scenario: plain Django + @login_required + ValidationError.
    recipe = {
        'contract_id': 'like-listing-validationerror',
        'match': {
            'method': 'GET',
            'route': 'listing/<str:id>/like/',
            'exception_type': 'ValidationError',
        },
        'url_name': 'like_listing',
        'fixture_key': 'invalid_listing_id_fixture',
        'requires_db': True,
        'uses_transaction': False,
        'request_method': 'get',
        'query_params': [],
        'json_body': None,
        'pre_fix_exception_import': 'from django.core.exceptions import ValidationError',
        'pre_fix_exception_name': 'ValidationError',
        'expected_status': 404,
        'expected_json_template': None,
        'verify_no_partial_db': False,
        'absent_skus': [],
        'preserved_sku': None,
        'response_mode': 'exception',
        'forbidden_response_patterns': [],
        'test_client': 'auto',
        'auth_user_ctx_key': 'user',
        'provenance': {},
    }
    norm = validate_approved_recipe(recipe, workflow_config=cfg)
    assert norm['test_client'] == 'auto'
    assert norm['auth_user_ctx_key'] == 'user'
    contract = recipe_to_test_contract(norm, workflow_config=cfg)
    inc = {
        'id': 15,
        'request_id': None,
        'method': 'GET',
        'route': 'listing/<str:id>/like/',
        'exception_type': 'ValidationError',
    }

    real_find_spec = importlib.util.find_spec

    # Simulate plain Django project without DRF installed.
    monkeypatch.setattr(
        importlib.util,
        'find_spec',
        lambda name, *args, **kwargs: None if name == 'rest_framework' else real_find_spec(name, *args, **kwargs),
    )
    repro_code = _render_test_code(contract, inc, 'reproduce', cfg)
    reg_code = _render_test_code(contract, inc, 'regression', cfg)
    validate_generated_test_code(repro_code, contract, 'reproduce')
    validate_generated_test_code(reg_code, contract, 'regression')

    for code in (repro_code, reg_code):
        assert 'from django.test import Client' in code
        assert 'rest_framework' not in code
        assert 'client = Client()' in code
        assert "client.force_login(ctx['user'])" in code
    assert 'with pytest.raises(ValidationError):' in repro_code
    assert 'assert response.status_code == 404' in reg_code
    assert 'response.data' not in reg_code

    # AST validator must reject code missing the required force_login call.
    with pytest.raises(GeneratedTestValidationError, match='force_login'):
        validate_generated_test_code(
            reg_code.replace("    client.force_login(ctx['user'])\n", ''),
            contract,
            'regression',
        )

    # Simulate DRF installed: 'auto' preserves APIClient behavior.
    monkeypatch.setattr(importlib.util, 'find_spec', lambda name, *args, **kwargs: object() if name == 'rest_framework' else real_find_spec(name, *args, **kwargs))
    drf_reg_code = _render_test_code(contract, inc, 'regression', cfg)
    validate_generated_test_code(drf_reg_code, contract, 'regression')
    assert 'from rest_framework.test import APIClient' in drf_reg_code
    assert 'client = APIClient()' in drf_reg_code
    assert "client.force_login(ctx['user'])" in drf_reg_code
    assert 'assert response.data' in drf_reg_code

    # Explicit test_client='django' uses json.dumps / content_type and response.json().
    json_recipe = {
        **recipe,
        'request_method': 'post',
        'json_body': {'liked': True},
        'expected_status': 200,
        'expected_json_template': {'is_liked_by_user': True},
        'test_client': 'django',
    }
    json_contract = recipe_to_test_contract(json_recipe, workflow_config=cfg)
    json_reg = _render_test_code(json_contract, {**inc, 'method': 'POST'}, 'regression', cfg)
    validate_generated_test_code(json_reg, json_contract, 'regression')
    assert 'import json' in json_reg
    assert "data=json.dumps(payload), content_type='application/json'" in json_reg
    assert "assert response.json() == {" in json_reg
    assert "'is_liked_by_user': True" in json_reg
    assert 'rest_framework' not in json_reg

    # Explicit test_client='django' list spec uses response.json().
    list_recipe = {
        **recipe,
        'expected_status': 200,
        'expected_json_template': None,
        'expected_list_spec': {'min_length': 1},
        'test_client': 'django',
    }
    list_contract = recipe_to_test_contract(list_recipe, workflow_config=cfg)
    list_reg = _render_test_code(list_contract, inc, 'regression', cfg)
    validate_generated_test_code(list_reg, list_contract, 'regression')
    assert 'response_data = response.json()' in list_reg
    assert 'assert isinstance(response_data, list)' in list_reg

    # Validation & security rejections.
    with pytest.raises(ApprovedStoreError, match='test_client'):
        validate_approved_recipe({**recipe, 'test_client': 'requests'}, workflow_config=cfg)
    with pytest.raises(ApprovedStoreError, match='drf_response'):
        validate_approved_recipe(
            {
                **recipe,
                'response_mode': 'drf_response',
                'forbidden_response_patterns': ['secret'],
                'test_client': 'django',
            },
            workflow_config=cfg,
        )
    with pytest.raises(ApprovedStoreError, match='valid identifier'):
        validate_approved_recipe(
            {**recipe, 'auth_user_ctx_key': 'user); os.system("id")'},
            workflow_config=cfg,
        )
    with pytest.raises(ApprovedStoreError, match='requires_db=true'):
        validate_approved_recipe(
            {**recipe, 'requires_db': False, 'fixture_key': 'no_fixture'},
            workflow_config=DEFAULT_WORKFLOW_CONFIG,
        )
    with pytest.raises(ApprovedStoreError, match='no_fixture'):
        validate_approved_recipe(
            {**recipe, 'fixture_key': 'no_fixture'},
            workflow_config=DEFAULT_WORKFLOW_CONFIG,
        )
    # Direct TestContract validation check too.
    bad_contract = recipe_to_test_contract({**recipe, 'test_client': 'drf'}, workflow_config=cfg)
    with pytest.raises(GeneratedTestValidationError, match='drf_response'):
        _validate_contract_consistency(
            type(bad_contract)(**{**bad_contract.__dict__, 'response_mode': 'drf_response', 'test_client': 'django'}),
            cfg,
        )


def test_declarative_path_kwargs_and_auth_mode_test_user():
    from bfl_local.generator import (
        GeneratedTestValidationError,
        _render_test_code,
        validate_generated_test_code,
    )
    from bfl_local.models import validate_path_kwargs

    assert validate_path_kwargs({'id': 'not-a-uuid', 'count': 3}) == {
        'id': 'not-a-uuid',
        'count': 3,
    }
    assert validate_path_kwargs(None) is None
    for bad in (
        ['not-a-dict'],
        {'1bad': 'x'},
        {'id': True},
        {'id': ''},
        {'id': 'bad\nvalue'},
        {'id': 'x' * 201},
        {'id': {'nested': 1}},
    ):
        with pytest.raises(ValueError):
            validate_path_kwargs(bad)

    recipe = {
        'contract_id': 'like-listing-validationerror',
        'match': {
            'method': 'GET',
            'route': 'listing/<str:id>/like/',
            'exception_type': 'ValidationError',
        },
        'url_name': 'like_listing',
        'fixture_key': 'no_fixture',
        'requires_db': True,
        'uses_transaction': False,
        'request_method': 'get',
        'query_params': [],
        'json_body': None,
        'pre_fix_exception_import': 'from django.core.exceptions import ValidationError',
        'pre_fix_exception_name': 'ValidationError',
        'expected_status': 404,
        'expected_json_template': None,
        'verify_no_partial_db': False,
        'absent_skus': [],
        'preserved_sku': None,
        'response_mode': 'exception',
        'forbidden_response_patterns': [],
        'test_client': 'django',
        'auth_mode': 'test_user',
        'path_kwargs': {'id': 'not-a-uuid'},
        'provenance': {},
    }
    norm = validate_approved_recipe(recipe, workflow_config=DEFAULT_WORKFLOW_CONFIG)
    assert norm['auth_mode'] == 'test_user'
    assert norm['path_kwargs'] == {'id': 'not-a-uuid'}
    contract = recipe_to_test_contract(norm, workflow_config=DEFAULT_WORKFLOW_CONFIG)
    inc = {
        'id': 15,
        'request_id': None,
        'method': 'GET',
        'route': 'listing/<str:id>/like/',
        'exception_type': 'ValidationError',
    }
    repro_code = _render_test_code(contract, inc, 'reproduce', DEFAULT_WORKFLOW_CONFIG)
    reg_code = _render_test_code(contract, inc, 'regression', DEFAULT_WORKFLOW_CONFIG)
    validate_generated_test_code(repro_code, contract, 'reproduce')
    validate_generated_test_code(reg_code, contract, 'regression')

    for code in (repro_code, reg_code):
        assert 'from bfl_local.runtime import create_test_user' in code
        assert 'from django.test import Client' in code
        assert 'rest_framework' not in code
        assert "url = reverse('like_listing', kwargs={'id': 'not-a-uuid'})" in code
        assert 'client.force_login(create_test_user())' in code
    assert 'with pytest.raises(ValidationError):' in repro_code
    assert 'assert response.status_code == 404' in reg_code

    # AST validator must reject code missing create_test_user force_login.
    with pytest.raises(GeneratedTestValidationError, match='create_test_user'):
        validate_generated_test_code(
            reg_code.replace('    client.force_login(create_test_user())\n', ''),
            contract,
            'regression',
        )

    # Validation rejections for conflicting auth_mode combinations.
    with pytest.raises(ApprovedStoreError, match='auth_mode'):
        validate_approved_recipe({**recipe, 'auth_mode': 'anonymous'})
    with pytest.raises(ApprovedStoreError, match='requires_db'):
        validate_approved_recipe({**recipe, 'requires_db': False})
    with pytest.raises(ApprovedStoreError, match='auth_user_ctx_key'):
        validate_approved_recipe({**recipe, 'auth_user_ctx_key': 'user'})
    with pytest.raises(ApprovedStoreError, match='auth_user_ctx_key'):
        validate_approved_recipe({**recipe, 'auth_mode': 'fixture'})


def test_draft_builder_requires_login_and_uuid_path_suggestion():
    from bfl_local.analyzer import _view_requires_login
    from bfl_local.draft_builder import build_draft_contract

    func_decorated = ast.parse('@login_required\ndef like_view(request, id):\n    pass\n').body[0]
    func_qualified = ast.parse('@decorators.login_required(login_url="/login/")\ndef v(request):\n    pass\n').body[0]
    func_plain = ast.parse('def public_view(request):\n    pass\n').body[0]

    assert _view_requires_login(func_decorated, []) is True
    assert _view_requires_login(func_qualified, []) is True
    assert _view_requires_login(func_plain, []) is False
    assert _view_requires_login(None, ['LoginRequiredMixin']) is True
    assert _view_requires_login(None, ['View']) is False

    fake_analysis = {
        'api_exceptions': {},
        'seed_commands': [],
        'test_fixtures': [],
        'models': {
            'main.Listing': {
                'source_file': 'main/models.py',
                'fields': [
                    {'name': 'id', 'type': 'UUIDField', 'primary_key': True, 'unique': True},
                ],
                'constraints': [],
            }
        },
        'endpoints': [
            {
                'method': 'GET',
                'route': 'listing/<str:id>/like/',
                'url_name': 'like_listing',
                'view': {
                    'name': 'like_listing_view',
                    'source_file': 'main/views.py',
                    'line': 10,
                    'serializer_class': None,
                    'requires_login': True,
                },
                'path_converters': [{'converter': 'str', 'name': 'id'}],
                'exceptions_raised': [],
                'models_referenced': ['main.Listing'],
                'request': {'data_keys': [], 'query_param_keys': []},
                'json_field_accesses': [],
                'transaction': {'uses_atomic': False, 'kinds': []},
                'orm_operations': [],
                'existing_tests': [],
            }
        ],
    }
    draft = build_draft_contract(
        {'id': 15, 'method': 'GET', 'route': 'listing/<str:id>/like/', 'exception_type': 'ValidationError'},
        analysis=fake_analysis,
    )
    assert draft['match']['matched'] is True
    assert draft['endpoint']['requires_login']['value'] is True
    assert draft['reproduction_proposal']['auth_mode']['value'] == 'test_user'
    assert draft['reproduction_proposal']['auth_mode']['status'] == 'inferred'
    assert draft['reproduction_proposal']['path_params']['status'] == 'inferred'
    assert draft['reproduction_proposal']['path_params']['value']['values'] == {'id': 'not-a-uuid'}


def test_sqlite_compatibility_and_shim_isolation(tmp_path):
    from types import SimpleNamespace
    from bfl_local.verifier import check_sqlite_compatibility, run_local_pytest

    class ArrayField:
        __module__ = 'django.contrib.postgres.fields'

    class CharField:
        __module__ = 'django.db.models.fields'

    fake_pg_field = ArrayField()
    fake_pg_field.name = 'tags'
    fake_char_field = CharField()
    fake_char_field.name = 'title'

    fake_model = SimpleNamespace(
        _meta=SimpleNamespace(
            label='shop.Item',
            get_fields=lambda: [fake_char_field, fake_pg_field],
        )
    )
    incompat = check_sqlite_compatibility(models=[fake_model])
    assert incompat == [{'model': 'shop.Item', 'field': 'tags', 'type': 'ArrayField'}]

    # Verify --test-db sqlite creates an ephemeral shim and never touches host settings.py.
    host_settings = tmp_path / 'dummy_host_settings.py'
    original_content = (
        "SECRET_KEY = 'test-secret'\n"
        "DATABASES = {'default': {'ENGINE': 'django.db.backends.postgresql', 'NAME': 'missing'}}\n"
    )
    host_settings.write_text(original_content, encoding='utf-8')
    test_file = tmp_path / 'test_shim.py'
    test_file.write_text(
        "import os, importlib\n"
        "def test_uses_sqlite_shim():\n"
        "    assert os.environ['DJANGO_SETTINGS_MODULE'] == '_bfl_test_settings'\n"
        "    mod = importlib.import_module(os.environ['DJANGO_SETTINGS_MODULE'])\n"
        "    assert mod.DATABASES['default']['ENGINE'] == 'django.db.backends.sqlite3'\n"
        "    assert mod.DATABASES['default']['NAME'] == ':memory:'\n",
        encoding='utf-8',
    )
    code, output, junit_xml = run_local_pytest(
        test_file,
        env_overrides={
            'PYTHONPATH': str(tmp_path),
            'DJANGO_SETTINGS_MODULE': 'dummy_host_settings',
        },
        test_db='sqlite',
    )
    assert code == 0, output
    assert junit_xml is not None
    assert host_settings.read_text(encoding='utf-8') == original_content

    # Missing or malformed DJANGO_SETTINGS_MODULE fails loudly.
    bad_code, bad_out, _ = run_local_pytest(
        test_file,
        env_overrides={'DJANGO_SETTINGS_MODULE': 'bad;import os'},
        test_db='sqlite',
    )
    assert bad_code is None
    assert 'Invalid or missing DJANGO_SETTINGS_MODULE' in bad_out


def test_create_test_user_rejects_unsupported_required_fields(monkeypatch):
    import types
    from bfl_local.runtime import create_test_user

    fake_user_model = types.SimpleNamespace(
        REQUIRED_FIELDS=['email', 'tenant_code'],
        USERNAME_FIELD='username',
        _meta=types.SimpleNamespace(label='accounts.CustomUser'),
    )
    fake_auth = types.ModuleType('django.contrib.auth')
    fake_auth.get_user_model = lambda: fake_user_model
    monkeypatch.setitem(sys.modules, 'django.contrib', types.ModuleType('django.contrib'))
    monkeypatch.setitem(sys.modules, 'django.contrib.auth', fake_auth)

    with pytest.raises(RuntimeError, match='tenant_code'):
        create_test_user()


def test_wizard_end_to_end_plain_django_authenticated_uuid(tmp_path):
    """Run `bfl-local wizard` in an isolated plain-Django project mimicking Incident #15."""
    project_dir = tmp_path / 'sample_django'
    app_dir = project_dir / 'main'
    app_dir.mkdir(parents=True)
    (app_dir / '__init__.py').write_text('', encoding='utf-8')
    (app_dir / 'models.py').write_text(
        'import uuid\n'
        'from django.db import models\n\n'
        'class Listing(models.Model):\n'
        '    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)\n'
        '    title = models.CharField(max_length=50)\n',
        encoding='utf-8',
    )
    (app_dir / 'views.py').write_text(
        'from django.contrib.auth.decorators import login_required\n'
        'from django.http import JsonResponse\n'
        'from django.shortcuts import get_object_or_404\n'
        'from .models import Listing\n\n'
        '@login_required\n'
        'def like_listing_view(request, id):\n'
        '    listing = get_object_or_404(Listing, id=id)\n'
        "    return JsonResponse({'id': str(listing.id)})\n",
        encoding='utf-8',
    )
    (project_dir / 'urls.py').write_text(
        'from django.urls import path\n'
        'from main.views import like_listing_view\n\n'
        'urlpatterns = [\n'
        "    path('listing/<str:id>/like/', like_listing_view, name='like_listing'),\n"
        ']\n',
        encoding='utf-8',
    )
    settings_text = (
        f"from pathlib import Path\n"
        f"BASE_DIR = Path({str(project_dir)!r})\n"
        "SECRET_KEY = 'wizard-test-secret'\n"
        "DEBUG = True\n"
        "ALLOWED_HOSTS = ['testserver', 'localhost']\n"
        "INSTALLED_APPS = [\n"
        "    'django.contrib.auth',\n"
        "    'django.contrib.contenttypes',\n"
        "    'django.contrib.sessions',\n"
        "    'main',\n"
        "]\n"
        "MIDDLEWARE = [\n"
        "    'django.contrib.sessions.middleware.SessionMiddleware',\n"
        "    'django.middleware.common.CommonMiddleware',\n"
        "    'django.contrib.auth.middleware.AuthenticationMiddleware',\n"
        "]\n"
        "ROOT_URLCONF = 'urls'\n"
        "DATABASES = {'default': {'ENGINE': 'django.db.backends.postgresql', 'NAME': 'unused'}}\n"
        "DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'\n"
    )
    settings_path = project_dir / 'sample_settings.py'
    settings_path.write_text(settings_text, encoding='utf-8')

    incident_path = tmp_path / 'incident_15.json'
    incident_path.write_text(
        '{"id": 15, "request_id": null, "method": "GET", '
        '"route": "listing/<str:id>/like/", "exception_type": "ValidationError"}',
        encoding='utf-8',
    )
    store_path = project_dir / '.bfl' / 'approved_contracts.json'
    out_dir = project_dir / 'generated_tests'

    # Run in subprocess with PYTHONPATH pointing at bfl-local repo root and DRF hidden
    # so 'auto' proves plain Django Client selection without touching host env.
    import os

    sub_env = {**os.environ}
    repo_root = str(PKG_ROOT.parent)
    sub_env['PYTHONPATH'] = (
        f'{repo_root}{os.pathsep}{sub_env["PYTHONPATH"]}'
        if sub_env.get('PYTHONPATH')
        else repo_root
    )
    runner = (
        "import importlib.util\n"
        "_real_find_spec = importlib.util.find_spec\n"
        "importlib.util.find_spec = lambda name, *a, **kw: None if name == 'rest_framework' else _real_find_spec(name, *a, **kw)\n"
        "from bfl_local.cli import main\n"
        "raise SystemExit(main([\n"
        "    'wizard',\n"
        f"    '--incident-json', {str(incident_path)!r},\n"
        "    '--settings', 'sample_settings',\n"
        f"    '--pythonpath', {str(project_dir)!r},\n"
        f"    '--base-dir', {str(project_dir)!r},\n"
        f"    '--store', {str(store_path)!r},\n"
        f"    '--out-dir', {str(out_dir)!r},\n"
        "    '--test-db', 'sqlite',\n"
        "    '--no-submit',\n"
        "    '--yes',\n"
        "]))\n"
    )
    proc = subprocess.run(
        [sys.executable, '-c', runner],
        cwd=str(project_dir),
        env=sub_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f'STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}'
    assert '"phase": "reproduction"' in proc.stdout
    assert '"result": "passed"' in proc.stdout
    assert '"failure_category": "original_bug"' in proc.stdout
    assert settings_path.read_text(encoding='utf-8') == settings_text

    repro_files = list(out_dir.glob('*_reproduce.py'))
    reg_files = list(out_dir.glob('*_regression.py'))
    assert len(repro_files) == 1
    assert len(reg_files) == 1

    repro_code = repro_files[0].read_text(encoding='utf-8')
    reg_code = reg_files[0].read_text(encoding='utf-8')
    for code in (repro_code, reg_code):
        assert 'from django.test import Client' in code
        assert 'client.force_login(create_test_user())' in code
        assert "kwargs={'id': 'not-a-uuid'}" in code
        assert 'rest_framework' not in code
    assert 'from django.core.exceptions import ValidationError' in repro_code
    assert 'with pytest.raises(ValidationError):' in repro_code
    assert 'assert response.status_code == 404' in reg_code

    # Verify fixed-phase fails on the buggy code with the original ValidationError.
    verify_buggy = subprocess.run(
        [
            sys.executable, '-m', 'bfl_local.cli', 'verify',
            '--incident-json', str(incident_path),
            '--phase', 'fixed',
            '--settings', 'sample_settings',
            '--pythonpath', str(project_dir),
            '--base-dir', str(project_dir),
            '--store', str(store_path),
            '--out-dir', str(out_dir),
            '--test-db', 'sqlite',
            '--no-submit',
        ],
        cwd=str(project_dir),
        env=sub_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert verify_buggy.returncode == 1, verify_buggy.stdout + verify_buggy.stderr
    assert '"result": "failed"' in verify_buggy.stdout

    # Fix view to handle invalid UUID cleanly with HTTP 404 while preserving route contract.
    buggy_view = (app_dir / 'views.py').read_text(encoding='utf-8')
    (app_dir / 'views.py').write_text(
        'import uuid\n'
        'from django.contrib.auth.decorators import login_required\n'
        'from django.http import HttpResponseNotFound, JsonResponse\n'
        'from django.shortcuts import get_object_or_404\n'
        'from .models import Listing\n\n'
        '@login_required\n'
        'def like_listing_view(request, id):\n'
        '    try:\n'
        '        listing_id = uuid.UUID(id)\n'
        '    except ValueError:\n'
        '        return HttpResponseNotFound()\n'
        '    listing = get_object_or_404(Listing, id=listing_id)\n'
        "    return JsonResponse({'id': str(listing.id)})\n",
        encoding='utf-8',
    )
    verify_fixed = subprocess.run(
        [
            sys.executable, '-m', 'bfl_local.cli', 'verify',
            '--incident-json', str(incident_path),
            '--phase', 'fixed',
            '--settings', 'sample_settings',
            '--pythonpath', str(project_dir),
            '--base-dir', str(project_dir),
            '--store', str(store_path),
            '--out-dir', str(out_dir),
            '--test-db', 'sqlite',
            '--no-submit',
        ],
        cwd=str(project_dir),
        env=sub_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert verify_fixed.returncode == 0, verify_fixed.stdout + verify_fixed.stderr
    assert '"result": "passed"' in verify_fixed.stdout

    # Reintroduce original bug and prove `verify --phase reintroduced` detects exact ValidationError.
    (app_dir / 'views.py').write_text(buggy_view, encoding='utf-8')
    verify_reintro = subprocess.run(
        [
            sys.executable, '-m', 'bfl_local.cli', 'verify',
            '--incident-json', str(incident_path),
            '--phase', 'reintroduced',
            '--settings', 'sample_settings',
            '--pythonpath', str(project_dir),
            '--base-dir', str(project_dir),
            '--store', str(store_path),
            '--out-dir', str(out_dir),
            '--test-db', 'sqlite',
            '--no-submit',
        ],
        cwd=str(project_dir),
        env=sub_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert verify_reintro.returncode == 0, verify_reintro.stdout + verify_reintro.stderr
    assert '"result": "passed"' in verify_reintro.stdout
    assert '"failure_category": "original_bug"' in verify_reintro.stdout

    # Test SQLite incompatibility error path cleanly inside wizard.
    (app_dir / 'models.py').write_text(
        'import uuid\n'
        'from django.db import models\n\n'
        'class ArrayField(models.CharField):\n'
        '    pass\n\n'
        'class Listing(models.Model):\n'
        '    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)\n'
        '    tags = ArrayField(max_length=50)\n',
        encoding='utf-8',
    )
    bad_sqlite = subprocess.run(
        [
            sys.executable, '-m', 'bfl_local.cli', 'wizard',
            '--incident-json', str(incident_path),
            '--settings', 'sample_settings',
            '--pythonpath', str(project_dir),
            '--base-dir', str(project_dir),
            '--store', str(store_path),
            '--out-dir', str(out_dir),
            '--test-db', 'sqlite',
            '--no-submit',
            '--yes',
        ],
        cwd=str(project_dir),
        env=sub_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_sqlite.returncode == 2
    assert 'incompatible with PostgreSQL-only model field' in bad_sqlite.stderr
    assert 'ArrayField' in bad_sqlite.stderr


def test_invalid_uuid_against_uuid_route_avoids_no_reverse_match(tmp_path):
    """Invalid UUIDs against <uuid:id> emit a URL-encoded literal path; valid UUIDs & <str:id> keep reverse()."""
    import os
    from bfl_local.generator import (
        GeneratedTestValidationError,
        _build_concrete_url_for_invalid_uuid,
        _render_test_code,
        validate_generated_test_code,
    )
    from bfl_local.verifier import run_local_pytest

    base_recipe = {
        'contract_id': 'like-listing-uuid',
        'match': {
            'method': 'GET',
            'route': 'listing/<uuid:id>/like/',
            'exception_type': 'ValidationError',
        },
        'url_name': 'like_listing',
        'fixture_key': 'no_fixture',
        'requires_db': True,
        'uses_transaction': False,
        'request_method': 'get',
        'query_params': [],
        'json_body': None,
        'pre_fix_exception_import': 'from django.core.exceptions import ValidationError',
        'pre_fix_exception_name': 'ValidationError',
        'expected_status': 404,
        'expected_json_template': None,
        'verify_no_partial_db': False,
        'absent_skus': [],
        'preserved_sku': None,
        'response_mode': 'exception',
        'forbidden_response_patterns': [],
        'test_client': 'django',
        'auth_mode': 'test_user',
        'path_kwargs': {'id': 'not-a-uuid'},
        'provenance': {},
    }
    inc = {
        'id': 15,
        'request_id': None,
        'method': 'GET',
        'route': 'listing/<uuid:id>/like/',
        'exception_type': 'ValidationError',
    }

    # 1. Invalid UUID against <uuid:id> generates literal URL and passes real Django 404 check.
    invalid_contract = recipe_to_test_contract(
        validate_approved_recipe(base_recipe, workflow_config=DEFAULT_WORKFLOW_CONFIG),
        workflow_config=DEFAULT_WORKFLOW_CONFIG,
    )
    invalid_code = _render_test_code(invalid_contract, inc, 'regression', DEFAULT_WORKFLOW_CONFIG)
    validate_generated_test_code(invalid_code, invalid_contract, 'regression')
    assert "url = '/listing/not-a-uuid/like/'" in invalid_code
    assert 'reverse(' not in invalid_code
    assert 'from django.urls import reverse' not in invalid_code
    assert 'assert response.status_code == 404' in invalid_code

    # URL encoding and security validations are preserved.
    assert (
        _build_concrete_url_for_invalid_uuid(
            'listing/<uuid:id>/like/',
            {'id': 'bad uuid/x?y=1#z'},
        )
        == '/listing/bad%20uuid%2Fx%3Fy%3D1%23z/like/'
    )
    # Uppercase UUID does not match Django's lowercase UUIDConverter regex.
    assert (
        _build_concrete_url_for_invalid_uuid(
            'listing/<uuid:id>/like/',
            {'id': '550E8400-E29B-41D4-A716-446655440000'},
        )
        == '/listing/550E8400-E29B-41D4-A716-446655440000/like/'
    )
    with pytest.raises(GeneratedTestValidationError, match='Missing path_kwargs'):
        _build_concrete_url_for_invalid_uuid(
            'org/<str:org>/listing/<uuid:id>/like/',
            {'id': 'not-a-uuid'},
        )
    with pytest.raises(GeneratedTestValidationError, match='Unexpected path_kwargs'):
        _build_concrete_url_for_invalid_uuid(
            'listing/<uuid:id>/like/',
            {'id': 'not-a-uuid', 'extra': '1'},
        )
    with pytest.raises(GeneratedTestValidationError, match='path traversal'):
        _build_concrete_url_for_invalid_uuid(
            'listing/<uuid:id>/like/',
            {'id': '..'},
        )

    # 2. Valid UUID against <uuid:id> keeps using reverse().
    valid_uuid = '550e8400-e29b-41d4-a716-446655440000'
    valid_recipe = {
        **base_recipe,
        'path_kwargs': {'id': valid_uuid},
        'expected_status': 200,
    }
    valid_contract = recipe_to_test_contract(
        validate_approved_recipe(valid_recipe, workflow_config=DEFAULT_WORKFLOW_CONFIG),
        workflow_config=DEFAULT_WORKFLOW_CONFIG,
    )
    valid_code = _render_test_code(valid_contract, inc, 'regression', DEFAULT_WORKFLOW_CONFIG)
    validate_generated_test_code(valid_code, valid_contract, 'regression')
    assert 'from django.urls import reverse' in valid_code
    assert f"url = reverse('like_listing', kwargs={{'id': '{valid_uuid}'}})" in valid_code

    # 3. Existing <str:id> behaviour remains unchanged (still uses reverse()).
    str_recipe = {
        **base_recipe,
        'contract_id': 'like-listing-str',
        'match': {**base_recipe['match'], 'route': 'listing/<str:id>/like/'},
    }
    str_contract = recipe_to_test_contract(
        validate_approved_recipe(str_recipe, workflow_config=DEFAULT_WORKFLOW_CONFIG),
        workflow_config=DEFAULT_WORKFLOW_CONFIG,
    )
    str_code = _render_test_code(
        str_contract,
        {**inc, 'route': 'listing/<str:id>/like/'},
        'regression',
        DEFAULT_WORKFLOW_CONFIG,
    )
    validate_generated_test_code(str_code, str_contract, 'regression')
    assert 'from django.urls import reverse' in str_code
    assert "url = reverse('like_listing', kwargs={'id': 'not-a-uuid'})" in str_code

    # Execute both generated <uuid:id> tests against a real Django <uuid:id> URLconf.
    project_dir = tmp_path / 'uuid_project'
    project_dir.mkdir()
    (project_dir / 'urls.py').write_text(
        'from django.contrib.auth.decorators import login_required\n'
        'from django.http import JsonResponse\n'
        'from django.urls import path\n\n'
        '@login_required\n'
        'def like_listing_view(request, id):\n'
        "    return JsonResponse({'id': str(id)})\n\n"
        'urlpatterns = [\n'
        "    path('listing/<uuid:id>/like/', like_listing_view, name='like_listing'),\n"
        ']\n',
        encoding='utf-8',
    )
    (project_dir / 'uuid_settings.py').write_text(
        "SECRET_KEY = 'uuid-test-secret'\n"
        "ALLOWED_HOSTS = ['testserver', 'localhost']\n"
        "INSTALLED_APPS = [\n"
        "    'django.contrib.auth',\n"
        "    'django.contrib.contenttypes',\n"
        "    'django.contrib.sessions',\n"
        "]\n"
        "MIDDLEWARE = [\n"
        "    'django.contrib.sessions.middleware.SessionMiddleware',\n"
        "    'django.middleware.common.CommonMiddleware',\n"
        "    'django.contrib.auth.middleware.AuthenticationMiddleware',\n"
        "]\n"
        "ROOT_URLCONF = 'urls'\n"
        "DATABASES = {'default': {'ENGINE': 'django.db.backends.sqlite3', 'NAME': ':memory:'}}\n",
        encoding='utf-8',
    )
    repo_root = str(PKG_ROOT.parent)
    pp = os.pathsep.join(
        p for p in (str(project_dir), repo_root, os.environ.get('PYTHONPATH', '')) if p
    )
    env_overrides = {'PYTHONPATH': pp, 'DJANGO_SETTINGS_MODULE': 'uuid_settings'}

    invalid_test_file = project_dir / 'test_invalid_uuid.py'
    invalid_test_file.write_text(invalid_code, encoding='utf-8')
    inv_rc, inv_out, _ = run_local_pytest(invalid_test_file, env_overrides=env_overrides)
    assert inv_rc == 0, inv_out

    valid_test_file = project_dir / 'test_valid_uuid.py'
    valid_test_file.write_text(valid_code, encoding='utf-8')
    val_rc, val_out, _ = run_local_pytest(valid_test_file, env_overrides=env_overrides)
    assert val_rc == 0, val_out


def test_converter_tightening_str_to_uuid_rules_and_full_cycle(tmp_path):
    """Allow only <str:name> -> <uuid:name> during ValidationError regression verification."""
    import os
    from bfl_local.generator import (
        _is_allowed_converter_tightening,
        verify_contract_url,
    )

    # Pure helper: allow strictly <str:name> -> <uuid:name> with everything else identical.
    assert _is_allowed_converter_tightening('listing/<str:id>/like/', 'listing/<uuid:id>/like/') is True
    assert _is_allowed_converter_tightening(
        'org/<str:org>/listing/<str:id>/like/',
        'org/<str:org>/listing/<uuid:id>/like/',
    ) is True
    # Reject identical route, reverse tightening, unrelated converters, renamed literals/params,
    # trailing slash changes, segment count changes, and stray angle brackets.
    for expected, actual in (
        ('listing/<str:id>/like/', 'listing/<str:id>/like/'),
        ('listing/<uuid:id>/like/', 'listing/<str:id>/like/'),
        ('listing/<str:id>/like/', 'listing/<int:id>/like/'),
        ('listing/<str:id>/like/', 'listing/<slug:id>/like/'),
        ('listing/<str:id>/like/', 'listing/<uuid:pk>/like/'),
        ('listing/<str:id>/like/', 'items/<uuid:id>/like/'),
        ('listing/<str:id>/like/', 'listing/<uuid:id>/like'),
        ('listing/<str:id>/like/', 'listing/<uuid:id>/'),
        ('listing/<str:id>/like/', 'listing/<uuid:id>/like/extra/'),
        ('listing/<id>/like/', 'listing/<uuid:id>/like/'),
        ('listing/<str:id>/like/', 'listing/<uuid:id>/<bad/'),
    ):
        assert _is_allowed_converter_tightening(expected, actual) is False, (
            f'Expected rejection for {expected!r} -> {actual!r}'
        )

    # Full reproduction (<str:id>) -> fixed (<uuid:id>) -> reintroduced (<str:id>) cycle via CLI.
    project_dir = tmp_path / 'tighten_demo'
    app_dir = project_dir / 'main'
    app_dir.mkdir(parents=True)
    (app_dir / '__init__.py').write_text('', encoding='utf-8')
    (app_dir / 'models.py').write_text(
        'import uuid\n'
        'from django.db import models\n\n'
        'class Listing(models.Model):\n'
        '    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)\n'
        '    title = models.CharField(max_length=50)\n',
        encoding='utf-8',
    )
    (app_dir / 'views.py').write_text(
        'from django.contrib.auth.decorators import login_required\n'
        'from django.http import JsonResponse\n'
        'from django.shortcuts import get_object_or_404\n'
        'from .models import Listing\n\n'
        '@login_required\n'
        'def like_listing_view(request, id):\n'
        '    listing = get_object_or_404(Listing, id=id)\n'
        "    return JsonResponse({'id': str(listing.id)})\n",
        encoding='utf-8',
    )
    str_urls = (
        'from django.urls import path\n'
        'from main.views import like_listing_view\n\n'
        'urlpatterns = [\n'
        "    path('listing/<str:id>/like/', like_listing_view, name='like_listing'),\n"
        ']\n'
    )
    uuid_urls = (
        'from django.urls import path\n'
        'from main.views import like_listing_view\n\n'
        'urlpatterns = [\n'
        "    path('listing/<uuid:id>/like/', like_listing_view, name='like_listing'),\n"
        ']\n'
    )
    urls_path = project_dir / 'urls.py'
    urls_path.write_text(str_urls, encoding='utf-8')
    (project_dir / 'tighten_settings.py').write_text(
        f"from pathlib import Path\n"
        f"BASE_DIR = Path({str(project_dir)!r})\n"
        "SECRET_KEY = 'tighten-test-secret'\n"
        "ALLOWED_HOSTS = ['testserver', 'localhost']\n"
        "INSTALLED_APPS = [\n"
        "    'django.contrib.auth',\n"
        "    'django.contrib.contenttypes',\n"
        "    'django.contrib.sessions',\n"
        "    'main',\n"
        "]\n"
        "MIDDLEWARE = [\n"
        "    'django.contrib.sessions.middleware.SessionMiddleware',\n"
        "    'django.middleware.common.CommonMiddleware',\n"
        "    'django.contrib.auth.middleware.AuthenticationMiddleware',\n"
        "]\n"
        "ROOT_URLCONF = 'urls'\n"
        "DATABASES = {'default': {'ENGINE': 'django.db.backends.sqlite3', 'NAME': ':memory:'}}\n"
        "DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'\n",
        encoding='utf-8',
    )
    incident_path = tmp_path / 'incident_15.json'
    incident_path.write_text(
        '{"id": 15, "request_id": null, "method": "GET", '
        '"route": "listing/<str:id>/like/", "exception_type": "ValidationError"}',
        encoding='utf-8',
    )
    store_path = project_dir / '.bfl' / 'approved_contracts.json'
    out_dir = project_dir / 'generated_tests'
    sub_env = {**os.environ}
    repo_root = str(PKG_ROOT.parent)
    sub_env['PYTHONPATH'] = (
        f'{repo_root}{os.pathsep}{sub_env["PYTHONPATH"]}'
        if sub_env.get('PYTHONPATH')
        else repo_root
    )
    common_flags = [
        '--incident-json', str(incident_path),
        '--settings', 'tighten_settings',
        '--pythonpath', str(project_dir),
        '--base-dir', str(project_dir),
        '--store', str(store_path),
        '--out-dir', str(out_dir),
        '--no-submit',
    ]

    # Phase 1: wizard approves <str:id> recipe (with DRF hidden so plain Django Client is chosen)
    # and confirms reproduction (ValidationError).
    wiz_runner = (
        "import importlib.util\n"
        "_real_find_spec = importlib.util.find_spec\n"
        "importlib.util.find_spec = lambda name, *a, **kw: None if name == 'rest_framework' else _real_find_spec(name, *a, **kw)\n"
        "from bfl_local.cli import main\n"
        f"raise SystemExit(main(['wizard', *{common_flags!r}, '--yes']))\n"
    )
    wiz_proc = subprocess.run(
        [sys.executable, '-c', wiz_runner],
        cwd=str(project_dir),
        env=sub_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert wiz_proc.returncode == 0, wiz_proc.stdout + wiz_proc.stderr
    assert '"result": "passed"' in wiz_proc.stdout
    assert '"failure_category": "original_bug"' in wiz_proc.stdout

    # Tighten URLconf to <uuid:id>: reproduction MUST still reject route drift.
    urls_path.write_text(uuid_urls, encoding='utf-8')
    repro_drift = subprocess.run(
        [sys.executable, '-m', 'bfl_local.cli', 'verify', *common_flags, '--phase', 'reproduction'],
        cwd=str(project_dir),
        env=sub_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert repro_drift.returncode == 2
    assert 'route drift' in repro_drift.stderr

    # Phase 2: fixed verification accepts <str:id> -> <uuid:id>, announces it visibly,
    # emits literal URL '/listing/not-a-uuid/like/', and passes with HTTP 404.
    fixed_proc = subprocess.run(
        [sys.executable, '-m', 'bfl_local.cli', 'verify', *common_flags, '--phase', 'fixed'],
        cwd=str(project_dir),
        env=sub_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert fixed_proc.returncode == 0, fixed_proc.stdout + fixed_proc.stderr
    assert '"result": "passed"' in fixed_proc.stdout
    assert 'accepted route tightening' in fixed_proc.stderr
    assert 'listing/<str:id>/like/' in fixed_proc.stderr
    assert 'listing/<uuid:id>/like/' in fixed_proc.stderr
    reg_file = next(out_dir.glob('*_regression.py'))
    reg_code = reg_file.read_text(encoding='utf-8')
    assert '# Effective route: listing/<uuid:id>/like/' in reg_code
    assert "url = '/listing/not-a-uuid/like/'" in reg_code
    assert 'reverse(' not in reg_code
    assert 'assert response.status_code == 404' in reg_code

    # Unrelated route change (renamed parameter) must still be rejected during fixed verification.
    urls_path.write_text(uuid_urls.replace('<uuid:id>', '<uuid:pk>'), encoding='utf-8')
    bad_drift = subprocess.run(
        [sys.executable, '-m', 'bfl_local.cli', 'verify', *common_flags, '--phase', 'fixed'],
        cwd=str(project_dir),
        env=sub_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_drift.returncode == 2
    assert 'route drift' in bad_drift.stderr

    # Phase 3: revert URLconf to <str:id> -> reintroduced detects exact ValidationError,
    # and regression test reverts cleanly to exact reverse() behavior (no tightening note).
    urls_path.write_text(str_urls, encoding='utf-8')
    reintro_proc = subprocess.run(
        [sys.executable, '-m', 'bfl_local.cli', 'verify', *common_flags, '--phase', 'reintroduced'],
        cwd=str(project_dir),
        env=sub_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert reintro_proc.returncode == 0, reintro_proc.stdout + reintro_proc.stderr
    assert '"result": "passed"' in reintro_proc.stdout
    assert '"failure_category": "original_bug"' in reintro_proc.stdout
    assert 'accepted route tightening' not in reintro_proc.stderr
    exact_reg_code = reg_file.read_text(encoding='utf-8')
    assert "url = reverse('like_listing', kwargs={'id': 'not-a-uuid'})" in exact_reg_code
    assert '# Effective route:' not in exact_reg_code

    # Non-ValidationError contracts must reject <str:id> -> <uuid:id> even when flag is True.
    from bfl_local.generator import GeneratedTestValidationError
    from bfl_local.models import ContractMatch, TestContract
    import bfl_local.generator as gen_mod

    monkeypatch_orig = gen_mod.find_route_template_by_name
    try:
        gen_mod.find_route_template_by_name = lambda _name: 'listing/<uuid:id>/like/'
        non_val_contract = TestContract(
            contract_id='other-exc',
            match=ContractMatch(method='GET', route='listing/<str:id>/like/', exception_type='KeyError'),
            url_name='like_listing',
            fixture_key='no_fixture',
            uses_transaction=False,
            request_method='get',
            query_params=(),
            json_body=None,
            pre_fix_exception_import='',
            pre_fix_exception_name='KeyError',
            expected_status=404,
            expected_json_template=None,
            verify_no_partial_db=False,
            absent_skus=(),
            preserved_sku=None,
        )
        with pytest.raises(GeneratedTestValidationError, match='route drift'):
            verify_contract_url(non_val_contract, allow_uuid_tightening=True)
        val_contract = TestContract(
            **{
                **non_val_contract.__dict__,
                'match': ContractMatch(
                    method='GET',
                    route='listing/<str:id>/like/',
                    exception_type='ValidationError',
                ),
            }
        )
        assert verify_contract_url(val_contract, allow_uuid_tightening=True) == 'listing/<uuid:id>/like/'
        with pytest.raises(GeneratedTestValidationError, match='route drift'):
            verify_contract_url(val_contract, allow_uuid_tightening=False)
    finally:
        gen_mod.find_route_template_by_name = monkeypatch_orig
