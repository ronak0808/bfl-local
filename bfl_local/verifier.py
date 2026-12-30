"""Host-agnostic local pytest execution and structured JUnit XML classification.

Strictly inspects structured <testcase>, <error>, <failure>, and <skipped>
elements. Never scans <system-out>, <system-err>, or traceback body text for
exception names, and contains zero benchmark-specific markers.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from typing import Any
import xml.etree.ElementTree as ET

from .analyzer import redact_secret_text

GENERATOR_VERSION = '1.0'
MAX_SUMMARY_LENGTH = 500
DEFAULT_PYTEST_TIMEOUT = 60
SUPPORTED_TEST_DBS = frozenset({'default', 'sqlite'})

_DOTTED_MODULE_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$')
_POSTGRES_ONLY_FIELD_TYPES = frozenset(
    {
        'ArrayField',
        'HStoreField',
        'CICharField',
        'CIEmailField',
        'CITextField',
        'IntegerRangeField',
        'BigIntegerRangeField',
        'DecimalRangeField',
        'DateTimeRangeField',
        'DateRangeField',
        'SearchVectorField',
        'SearchQueryField',
        'SearchRankField',
    }
)

_EXC_PREFIX_RE = re.compile(
    r'^([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)\s*(?::|$)'
)
_DRF_MATCH_ASSERT_RE = re.compile(
    r'^(?:AssertionError:\s*)?assert not <re\.Match object\b',
    re.IGNORECASE,
)
_DRF_STATUS_ASSERT_RE = re.compile(
    r'^(?:AssertionError:\s*)?assert\s+(\d{3})\s*==\s*(\d{3})\b',
    re.IGNORECASE,
)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def safe_summary(text: str, max_length: int = MAX_SUMMARY_LENGTH) -> str:
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    snippet = ' | '.join(lines[-4:]) if lines else ''
    redacted, _ = redact_secret_text(snippet, max_length=max_length)
    return redacted[:max_length]


def parse_junit_result(junit_xml: str | None) -> dict[str, Any]:
    """Parse pytest's built-in JUnit XML into structured test failure metadata."""
    empty = {
        'valid': False,
        'error_reason': 'missing_junit_xml',
        'testcase_count': 0,
        'has_error': False,
        'has_skipped': False,
        'failure_count': 0,
        'error_message': '',
        'failure_message': '',
        'failure_body': '',
        'exception_class': None,
        'qualified_exception': None,
    }
    if not junit_xml or not isinstance(junit_xml, str):
        return empty
    try:
        root = ET.fromstring(junit_xml)
    except ET.ParseError:
        return {**empty, 'error_reason': 'malformed_junit_xml'}

    if root.tag not in {'testsuites', 'testsuite'}:
        return {**empty, 'error_reason': 'unexpected_junit_root'}

    testcases = list(root.iter('testcase'))
    if len(testcases) != 1:
        return {
            **empty,
            'error_reason': f'expected_single_testcase_got_{len(testcases)}',
            'testcase_count': len(testcases),
        }

    tc = testcases[0]
    errors = tc.findall('error')
    failures = tc.findall('failure')
    skipped = tc.findall('skipped')

    error_message = (errors[0].attrib.get('message') or '').strip() if errors else ''
    failure_message = (failures[0].attrib.get('message') or '').strip() if failures else ''
    failure_body = (failures[0].text or '') if failures else ''

    exception_class = None
    qualified_exception = None
    if failure_message:
        first_line = failure_message.splitlines()[0].strip()
        match = _EXC_PREFIX_RE.match(first_line)
        if match:
            qualified_exception = match.group(1)
            exception_class = qualified_exception.rsplit('.', 1)[-1]

    return {
        'valid': True,
        'error_reason': '',
        'testcase_count': 1,
        'has_error': bool(errors),
        'has_skipped': bool(skipped),
        'failure_count': len(failures),
        'error_message': error_message,
        'failure_message': failure_message,
        'failure_body': failure_body,
        'exception_class': exception_class,
        'qualified_exception': qualified_exception,
    }


def _is_expected_drf_status_failure(
    parsed: dict[str, Any],
    pre_fix_status_code: int | None,
    expected_status: int | None,
) -> bool:
    """Confirm an assert <actual> == <expected> failure matches the status transition."""
    if (
        pre_fix_status_code is None
        or expected_status is None
        or pre_fix_status_code == expected_status
    ):
        return False
    if not parsed.get('valid') or parsed.get('failure_count') != 1:
        return False
    if parsed.get('exception_class') not in (None, 'AssertionError'):
        return False
    msg = (parsed.get('failure_message') or '').strip()
    first_line = msg.splitlines()[0].strip() if msg else ''
    match = _DRF_STATUS_ASSERT_RE.match(first_line)
    if not match:
        return False
    return int(match.group(1)) == pre_fix_status_code and int(match.group(2)) == expected_status


def _is_expected_drf_pattern_failure(
    parsed: dict[str, Any],
    forbidden_patterns: tuple[str, ...] = (),
) -> bool:
    """Confirm the failure is specifically the expected DRF forbidden-pattern assert."""
    if not parsed.get('valid') or parsed.get('failure_count') != 1:
        return False
    exc_cls = parsed.get('exception_class')
    if exc_cls not in (None, 'AssertionError'):
        return False
    msg = (parsed.get('failure_message') or '').strip()
    if not _DRF_MATCH_ASSERT_RE.match(msg):
        return False
    if not forbidden_patterns:
        return True
    body_lines = [line.strip() for line in (parsed.get('failure_body') or '').splitlines()]
    assert_lines = [
        line for line in body_lines if line.startswith('assert not re.search(')
    ]
    if not assert_lines:
        return False
    return any(
        repr(pattern) in line for line in assert_lines for pattern in forbidden_patterns
    )


def classify_tooling_marker(
    text: str,
    *,
    extra_fixture_markers: tuple[str, ...] = (),
) -> str | None:
    lowered = text.lower()
    tooling_markers: tuple[tuple[str, str], ...] = (
        ('error collecting', 'import_error'),
        ('modulenotfounderror', 'dependency_error'),
        ('importerror', 'import_error'),
        ('improperlyconfigured', 'config_error'),
        ('operationalerror', 'config_error'),
        ('no such table', 'config_error'),
        ('commanderror', 'fixture_error'),
        ("fixture '", 'fixture_error'),
        ('fixture "', 'fixture_error'),
        *((marker.lower(), 'fixture_error') for marker in extra_fixture_markers),
    )
    for marker, category in tooling_markers:
        if marker in lowered:
            return category
    return None


def classify_pytest_outcome(
    phase: str,
    exit_code: int,
    output: str,
    *,
    generator_mode: str | None = None,
    response_mode: str = 'exception',
    expected_exception: str | None = None,
    junit_xml: str | None = None,
    forbidden_patterns: tuple[str, ...] = (),
    extra_fixture_markers: tuple[str, ...] = (),
    pre_fix_status_code: int | None = None,
    expected_status: int | None = None,
) -> tuple[str, str, str]:
    """Classify local pytest execution using structured JUnit XML when available."""
    effective_mode = generator_mode or ('reproduce' if phase == 'reproduction' else 'regression')
    parsed = parse_junit_result(junit_xml) if junit_xml is not None else None

    if exit_code in {2, 3, 4}:
        category = classify_tooling_marker(
            output, extra_fixture_markers=extra_fixture_markers
        ) or 'tooling_error'
        return 'blocked', category, safe_summary(output)

    if exit_code == 5:
        return 'blocked', 'tooling_error', 'No pytest test was collected.'

    if exit_code not in {0, 1}:
        return 'blocked', 'tooling_error', safe_summary(output)

    if parsed is not None and not parsed['valid']:
        return 'blocked', 'tooling_error', f"Invalid structured pytest result ({parsed['error_reason']})."

    if parsed is not None and parsed['has_error']:
        category = classify_tooling_marker(
            parsed['error_message'] + '\n' + output,
            extra_fixture_markers=extra_fixture_markers,
        ) or 'tooling_error'
        return 'blocked', category, safe_summary(parsed['error_message'] or output)

    if parsed is not None and parsed['has_skipped']:
        return 'blocked', 'tooling_error', 'Generated test was unexpectedly skipped.'

    if exit_code == 1:
        tooling_source = parsed['failure_message'] if parsed is not None else output
        tooling_cat = classify_tooling_marker(
            tooling_source, extra_fixture_markers=extra_fixture_markers
        )
        if tooling_cat is not None:
            return 'blocked', tooling_cat, safe_summary(tooling_source)

        if phase == 'reproduction' and effective_mode == 'reproduce':
            msg = (parsed['failure_message'] if parsed is not None else output).lower()
            if 'did not raise' in msg:
                return 'failed', 'none', safe_summary(parsed['failure_message'] if parsed else output)
            if 'assertionerror' in msg or re.search(r'(?:^|\n)\s*(?:e\s+)?assert\s+', msg):
                return 'failed', 'assertion_failure', safe_summary(parsed['failure_message'] if parsed else output)
            return 'failed', 'unexpected_exception', safe_summary(parsed['failure_message'] if parsed else output)

        if phase == 'reintroduced':
            if parsed is None or not parsed['valid'] or parsed['failure_count'] != 1:
                return (
                    'blocked',
                    'tooling_error',
                    'Missing structured JUnit XML result for reintroduced verification.',
                )
            if response_mode == 'drf_response':
                if _is_expected_drf_pattern_failure(
                    parsed, forbidden_patterns
                ) or _is_expected_drf_status_failure(
                    parsed, pre_fix_status_code, expected_status
                ):
                    return 'passed', 'original_bug', safe_summary(parsed['failure_message'])
                msg_lower = parsed['failure_message'].lower()
                if msg_lower.startswith('assert ') or parsed['exception_class'] == 'AssertionError':
                    return 'failed', 'assertion_failure', safe_summary(parsed['failure_message'])
                return 'failed', 'unexpected_exception', safe_summary(parsed['failure_message'])

            if expected_exception:
                if '.' in expected_exception:
                    actual_qual = parsed.get('qualified_exception') or ''
                    if actual_qual == expected_exception or actual_qual.endswith(
                        f'.{expected_exception}'
                    ):
                        return 'passed', 'original_bug', safe_summary(parsed['failure_message'])
                elif parsed['exception_class'] == expected_exception:
                    return 'passed', 'original_bug', safe_summary(parsed['failure_message'])
            msg_lower = parsed['failure_message'].lower()
            if msg_lower.startswith('assert ') or parsed['exception_class'] == 'AssertionError':
                return 'failed', 'assertion_failure', safe_summary(parsed['failure_message'])
            return 'failed', 'unexpected_exception', safe_summary(parsed['failure_message'])

        summary_src = parsed['failure_message'] if parsed is not None else output
        return 'failed', 'assertion_failure', safe_summary(summary_src)

    if phase == 'reproduction' and effective_mode == 'reproduce':
        return (
            'passed',
            'original_bug',
            (
                f'Confirmed exact original exception ({expected_exception}).'
                if response_mode == 'exception' and expected_exception
                else 'Confirmed original DRF failure response.'
            ),
        )
    if phase == 'fixed':
        return 'passed', 'none', 'Generated regression test passed against current code.'
    return (
        'failed',
        'none',
        f'Test passed instead of reproducing the failure during {phase} phase.',
    )


def check_sqlite_compatibility(models: list[Any] | None = None) -> list[dict[str, str]]:
    """Inspect Django models for PostgreSQL-only field types incompatible with SQLite."""
    if models is None:
        from django.apps import apps

        models = list(apps.get_models())

    incompatible: list[dict[str, str]] = []
    for model in models:
        label = getattr(getattr(model, '_meta', None), 'label', getattr(model, '__name__', 'unknown'))
        for field in model._meta.get_fields():
            field_cls = type(field)
            field_type = field_cls.__name__
            module_name = getattr(field_cls, '__module__', '')
            if field_type in _POSTGRES_ONLY_FIELD_TYPES or module_name.startswith(
                'django.contrib.postgres.'
            ):
                incompatible.append(
                    {
                        'model': str(label),
                        'field': str(getattr(field, 'name', '?')),
                        'type': str(field_type),
                    }
                )
    return incompatible


def write_sqlite_settings_shim(orig_settings: str, target_dir: str | Path) -> str:
    """Write an ephemeral ``_bfl_test_settings.py`` overriding ``DATABASES`` to SQLite."""
    cleaned = (orig_settings or '').strip()
    if not cleaned or not _DOTTED_MODULE_RE.fullmatch(cleaned):
        raise ValueError(
            'Invalid or missing DJANGO_SETTINGS_MODULE for --test-db sqlite.'
        )
    shim_path = Path(target_dir) / '_bfl_test_settings.py'
    shim_path.write_text(
        f'from {cleaned} import *  # noqa: F401,F403\n\n'
        'DATABASES = {\n'
        "    'default': {\n"
        "        'ENGINE': 'django.db.backends.sqlite3',\n"
        "        'NAME': ':memory:',\n"
        '    }\n'
        '}\n',
        encoding='utf-8',
    )
    return '_bfl_test_settings'


def run_local_pytest(
    test_path: Path,
    timeout_seconds: int = DEFAULT_PYTEST_TIMEOUT,
    *,
    env_overrides: dict[str, str] | None = None,
    bootstrap_django: bool = False,
    test_db: str = 'default',
) -> tuple[int | None, str, str | None]:
    """Execute one generated pytest file locally with BFL reporting disabled.

    When ``test_db='sqlite'``, writes an ephemeral ``_bfl_test_settings.py`` shim
    inside the temporary directory that imports the host settings module and
    overrides ``DATABASES`` to an in-memory SQLite database. Host settings files
    are never modified.
    """
    if test_db not in SUPPORTED_TEST_DBS:
        raise ValueError(
            f"Unsupported test_db {test_db!r}; expected one of {sorted(SUPPORTED_TEST_DBS)}."
        )

    env = {
        **os.environ,
        'BFL_ENABLED': 'false',
        'BFL_INGEST_URL': '',
        'BFL_API_KEY': '',
    }
    if env_overrides:
        env.update(env_overrides)

    with tempfile.TemporaryDirectory(prefix='bfl_pytest_') as tmp_dir:
        if test_db == 'sqlite':
            orig_settings = (env.get('DJANGO_SETTINGS_MODULE') or '').strip()
            try:
                shim_module = write_sqlite_settings_shim(orig_settings, tmp_dir)
            except ValueError as exc:
                return None, str(exc), None
            existing_pp = env.get('PYTHONPATH', '')
            env['PYTHONPATH'] = (
                f'{tmp_dir}{os.pathsep}{existing_pp}' if existing_pp else tmp_dir
            )
            env['DJANGO_SETTINGS_MODULE'] = shim_module

        junit_path = Path(tmp_dir) / 'junit.xml'
        if bootstrap_django:
            boot_code = (
                'import django, pytest\n'
                'django.setup()\n'
                f'raise SystemExit(pytest.main(["-v", "--tb=short", '
                f'"--junitxml={junit_path}", {str(test_path)!r}]))\n'
            )
            cmd = [sys.executable, '-c', boot_code]
        else:
            cmd = [
                sys.executable,
                '-m',
                'pytest',
                '-v',
                '--tb=short',
                f'--junitxml={junit_path}',
                str(test_path),
            ]
        try:
            proc = subprocess.run(
                cmd,
                shell=False,
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                check=False,
            )
            junit_xml = (
                junit_path.read_text(encoding='utf-8') if junit_path.is_file() else None
            )
            return proc.returncode, (proc.stdout + '\n' + proc.stderr).strip(), junit_xml
        except subprocess.TimeoutExpired:
            return None, f'Local pytest execution timed out after {timeout_seconds}s.', None
        except OSError as exc:
            return None, f'Unable to invoke pytest ({type(exc).__name__}).', None
