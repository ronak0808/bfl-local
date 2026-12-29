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
