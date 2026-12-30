"""Host-agnostic deterministic matcher, code generator, and AST/URL validator.

Contains zero benchmark-specific imports. Host applications
supply fixture builders, rollback hooks, context placeholders, and model
exception allowlists through ``WorkflowConfig``.
"""

import ast
from dataclasses import dataclass
import importlib.util
import pprint
import re
from typing import Any
from urllib.parse import quote
import uuid

from django.urls import URLPattern, URLResolver, get_resolver

from .models import (
    SUPPORTED_AUTH_MODES,
    TestContract,
    WorkflowConfig,
    is_allowed_exception_mapping,
    is_safe_explicit_exception_import,
    resolve_workflow_config,
    validate_multipart_upload,
    validate_path_kwargs,
)

SUPPORTED_MODES = frozenset({'reproduce', 'regression'})
SUPPORTED_RESPONSE_MODES = frozenset({'exception', 'drf_response'})
SUPPORTED_TEST_CLIENTS = frozenset({'auto', 'drf', 'django'})
ALLOWED_INCIDENT_KEYS = frozenset(
    {'id', 'request_id', 'method', 'route', 'exception_type'}
)

_SIMPLE_FIELD_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*$')

_SAFE_IDENT_RE = re.compile(r'[^a-z0-9]+')
_CONTROL_CHARS_RE = re.compile(r'[\x00-\x1f\x7f]+')
_FORBIDDEN_CALL_NAMES = frozenset({'eval', 'exec', 'compile', '__import__'})
_FORBIDDEN_ATTR_CALLS = frozenset({('os', 'system'), ('subprocess', 'run'), ('subprocess', 'Popen')})
_SAFE_EXC_IMPORT_RE = re.compile(
    r'^from (?:django\.db|django\.core\.exceptions|rest_framework\.exceptions) '
    r'import ([A-Za-z_][A-Za-z0-9_]*)$'
)
_PATH_CONVERTER_RE = re.compile(
    r'<(?:(?P<converter>[A-Za-z_][A-Za-z0-9_]*):)?(?P<name>[A-Za-z_][A-Za-z0-9_]*)>'
)
_DJANGO_UUID_RE = re.compile(
    r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
)


class InvalidIncidentMetadataError(ValueError):
    """Raised when input incident metadata is malformed or incomplete."""


class ContractNotFoundError(LookupError):
    """Raised when no application-owned contract matches the incident."""


class GeneratedTestValidationError(ValueError):
    """Raised when generated pytest code fails AST or structural checks."""


@dataclass(frozen=True)
class GeneratedTest:
    filename: str
    code: str
    contract_id: str
    mode: str
    effective_route: str | None = None


def normalize_route(raw_route):
    return str(raw_route or '').strip().lstrip('/')


def _slugify(value, fallback='unknown', max_length=48):
    cleaned = _SAFE_IDENT_RE.sub('_', str(value or '').lower()).strip('_')
    return (cleaned or fallback)[:max_length].strip('_') or fallback


def _safe_comment_repr(value, max_length=120):
    single_line = _CONTROL_CHARS_RE.sub(' ', str(value or ''))
    return repr(single_line[:max_length])


def _normalize_incident_id(raw_value):
    if raw_value is None:
        return None
    if isinstance(raw_value, int) and not isinstance(raw_value, bool) and raw_value >= 0:
        return raw_value
    raise InvalidIncidentMetadataError('Incident id must be a non-negative integer or null.')


def _normalize_request_id(raw_value):
    if raw_value is None:
        return None
    if isinstance(raw_value, uuid.UUID):
        return str(raw_value)
    if isinstance(raw_value, str):
        stripped = raw_value.strip()
        if not stripped:
            return None
        try:
            return str(uuid.UUID(stripped))
        except ValueError as exc:
            raise InvalidIncidentMetadataError('request_id must be a valid UUID or null.') from exc
    raise InvalidIncidentMetadataError('request_id must be a valid UUID string or null.')


def validate_incident_metadata(incident):
    """Validate and normalize minimal BFL incident metadata."""
    if not isinstance(incident, dict):
        raise InvalidIncidentMetadataError('Incident metadata must be a JSON object.')
    for required in ('method', 'route', 'exception_type'):
        val = incident.get(required)
        if not isinstance(val, str) or not val.strip():
            raise InvalidIncidentMetadataError(f'{required} must be a non-empty string.')

    return {
        'id': _normalize_incident_id(incident.get('id')),
        'request_id': _normalize_request_id(incident.get('request_id')),
        'method': incident['method'].strip().upper(),
        'route': normalize_route(incident['route']),
        'exception_type': incident['exception_type'].strip(),
    }


def match_contract(incident, contracts=None):
    """Deterministically match validated incident metadata to one contract."""
    normalized = validate_incident_metadata(incident)
    key = (normalized['method'], normalized['route'], normalized['exception_type'])
    if contracts is None:
        raise ContractNotFoundError(
            f"No contract map supplied for {key[0]} {key[1]} ({key[2]}). "
            'Provide an explicit contracts dictionary.'
        )
    contract = contracts.get(key)
    if contract is None:
        raise ContractNotFoundError(
            f"No contract registered for {key[0]} {key[1]} ({key[2]}). "
            "Fall back to BFL's conservative draft generator."
        )
    return contract, normalized


def find_route_template_by_name(url_name, patterns=None, prefix=''):
    """Resolve a Django URL name to its canonical route template string."""
    if patterns is None:
        patterns = get_resolver().url_patterns
    for entry in patterns:
        if isinstance(entry, URLPattern):
            if entry.name == url_name:
                return f'{prefix}{entry.pattern}'.lstrip('/')
        elif isinstance(entry, URLResolver):
            found = find_route_template_by_name(
                url_name,
                patterns=entry.url_patterns,
                prefix=f'{prefix}{entry.pattern}',
            )
            if found is not None:
                return found
    return None


def _tokenize_route(route: str) -> list[tuple[str, str, str]] | None:
    """Split a normalized route into alternating literal and placeholder tokens.

    Returns ``None`` if any literal segment contains stray ``<`` or ``>`` chars.
    """
    tokens: list[tuple[str, str, str]] = []
    pos = 0
    for match in _PATH_CONVERTER_RE.finditer(route):
        if match.start() > pos:
            literal = route[pos : match.start()]
            if '<' in literal or '>' in literal:
                return None
            tokens.append(('lit', literal, ''))
        converter = match.group('converter') or ''
        name = match.group('name')
        tokens.append(('param', converter, name))
        pos = match.end()
    if pos < len(route):
        literal = route[pos:]
        if '<' in literal or '>' in literal:
            return None
        tokens.append(('lit', literal, ''))
    return tokens


def _is_allowed_converter_tightening(expected_route: str, actual_route: str) -> bool:
    """Allow only strict unidirectional ``<str:name>`` -> ``<uuid:name>`` tightening.

    Requires identical literal segments, segment count, trailing slash,
    parameter names, and parameter ordering. Rejects every unrelated change.
    """
    expected = normalize_route(expected_route)
    actual = normalize_route(actual_route)
    if expected == actual:
        return False
    expected_tokens = _tokenize_route(expected)
    actual_tokens = _tokenize_route(actual)
    if expected_tokens is None or actual_tokens is None:
        return False
    if len(expected_tokens) != len(actual_tokens):
        return False

    saw_tightening = False
    for exp_tok, act_tok in zip(expected_tokens, actual_tokens):
        exp_kind, exp_val, exp_name = exp_tok
        act_kind, act_val, act_name = act_tok
        if exp_kind != act_kind:
            return False
        if exp_kind == 'lit':
            if exp_val != act_val:
                return False
            continue
        if exp_name != act_name:
            return False
        if exp_val == act_val:
            continue
        if exp_val == 'str' and act_val == 'uuid':
            saw_tightening = True
            continue
        return False
    return saw_tightening


def verify_contract_url(
    contract: TestContract,
    *,
    allow_uuid_tightening: bool = False,
) -> str:
    """Ensure the contract's url_name still exists and return the validated live route."""
    actual_route = find_route_template_by_name(contract.url_name)
    if actual_route is None:
        raise GeneratedTestValidationError(
            f"URL name '{contract.url_name}' does not exist in Django URLconf."
        )
    expected_route = normalize_route(contract.match.route)
    normalized_actual = normalize_route(actual_route)
    if normalized_actual == expected_route:
        return normalized_actual
    if (
        allow_uuid_tightening
        and contract.match.exception_type == 'ValidationError'
        and _is_allowed_converter_tightening(expected_route, normalized_actual)
    ):
        return normalized_actual
    raise GeneratedTestValidationError(
        f"Contract '{contract.contract_id}' route drift: expected "
        f"'{expected_route}', got '{normalized_actual}'."
    )


def _validate_query_params(
    query_params: Any,
    request_method: str,
    json_body: dict[str, Any] | None,
) -> dict[str, str]:
    """Validate approved query parameters strictly for safe GET rendering."""
    if not query_params:
        return {}
    if request_method != 'get':
        raise GeneratedTestValidationError(
            f"query_params are currently supported only for GET requests (got '{request_method}')."
        )
    if json_body is not None:
        raise GeneratedTestValidationError(
            'GET requests with query_params must not also specify json_body.'
        )
    if not isinstance(query_params, (tuple, list)):
        raise GeneratedTestValidationError(
            'query_params must be a sequence of (key, value) string pairs.'
        )
    normalized: dict[str, str] = {}
    for entry in query_params:
        if not isinstance(entry, (tuple, list)) or len(entry) != 2:
            raise GeneratedTestValidationError(
                'Each query_params entry must be a 2-item (key, value) pair.'
            )
        key, value = entry
        if not isinstance(key, str) or not key.strip() or _CONTROL_CHARS_RE.search(key):
            raise GeneratedTestValidationError(
                'Each query_params key must be a non-empty string without control characters.'
            )
        if not isinstance(value, str) or _CONTROL_CHARS_RE.search(value):
            raise GeneratedTestValidationError(
                'Each query_params value must be a string without control characters.'
            )
        if key in normalized:
            raise GeneratedTestValidationError(
                f"Duplicate query_params key detected: {key!r}."
            )
        normalized[key] = value
    return normalized


def _resolve_test_client(contract: TestContract) -> str:
    requested = (contract.test_client or 'auto').strip().lower()
    if requested not in SUPPORTED_TEST_CLIENTS:
        raise GeneratedTestValidationError(
            f"Unsupported test_client '{contract.test_client}' on contract '{contract.contract_id}'."
        )
    if requested == 'auto':
        return 'drf' if importlib.util.find_spec('rest_framework') is not None else 'django'
    return requested


def _validate_contract_consistency(
    contract: TestContract,
    config: WorkflowConfig,
) -> None:
    resolved_client = _resolve_test_client(contract)
    if contract.response_mode == 'drf_response' and resolved_client == 'django':
        raise GeneratedTestValidationError(
            f"Contract '{contract.contract_id}' uses response_mode='drf_response' "
            "which requires DRF APIClient (test_client='drf')."
        )
    validate_path_kwargs(contract.path_kwargs, error_cls=GeneratedTestValidationError)
    if contract.auth_mode not in SUPPORTED_AUTH_MODES:
        raise GeneratedTestValidationError(
            f"Unsupported auth_mode '{contract.auth_mode}' on contract '{contract.contract_id}'."
        )
    if contract.auth_mode == 'test_user':
        if not contract.requires_db:
            raise GeneratedTestValidationError(
                f"Contract '{contract.contract_id}' cannot combine auth_mode='test_user' with requires_db=False."
            )
        if contract.auth_user_ctx_key is not None:
            raise GeneratedTestValidationError(
                f"Contract '{contract.contract_id}' cannot combine auth_mode='test_user' with auth_user_ctx_key."
            )
    elif contract.auth_mode == 'fixture' and contract.auth_user_ctx_key is None:
        raise GeneratedTestValidationError(
            f"Contract '{contract.contract_id}' with auth_mode='fixture' requires auth_user_ctx_key."
        )
    if contract.auth_user_ctx_key is not None:
        if not isinstance(contract.auth_user_ctx_key, str) or not _SIMPLE_FIELD_RE.fullmatch(
            contract.auth_user_ctx_key
        ):
            raise GeneratedTestValidationError(
                f"Contract '{contract.contract_id}' auth_user_ctx_key must be a valid identifier."
            )
        if not contract.requires_db:
            raise GeneratedTestValidationError(
                f"Contract '{contract.contract_id}' cannot combine auth_user_ctx_key with requires_db=False."
            )
        if contract.fixture_key == 'no_fixture':
            raise GeneratedTestValidationError(
                f"Contract '{contract.contract_id}' cannot combine auth_user_ctx_key with fixture_key='no_fixture'."
            )
    if not contract.requires_db:
        if contract.uses_transaction:
            raise GeneratedTestValidationError(
                f"Contract '{contract.contract_id}' cannot combine requires_db=False with uses_transaction=True."
            )
        if contract.verify_no_partial_db or contract.absent_skus or contract.preserved_sku is not None:
            raise GeneratedTestValidationError(
                f"Contract '{contract.contract_id}' cannot combine requires_db=False with DB rollback checks."
            )
        if contract.fixture_key != 'no_fixture':
            raise GeneratedTestValidationError(
                f"Contract '{contract.contract_id}' with requires_db=False must use fixture_key='no_fixture'."
            )
        if contract.pre_fix_exception_import.startswith('from django.db '):
            raise GeneratedTestValidationError(
                f"Contract '{contract.contract_id}' with requires_db=False cannot import django.db exceptions."
            )
    if contract.verify_no_partial_db and (not config.rollback_import or not config.rollback_fn):
        raise GeneratedTestValidationError(
            f"Contract '{contract.contract_id}' requires rollback verification, "
            'but WorkflowConfig defines no rollback_import/rollback_fn.'
        )
    if contract.pre_fix_status_code is not None:
        if contract.response_mode != 'drf_response':
            raise GeneratedTestValidationError(
                f"Contract '{contract.contract_id}' cannot set pre_fix_status_code "
                "unless response_mode is 'drf_response'."
            )
        if (
            isinstance(contract.pre_fix_status_code, bool)
            or not isinstance(contract.pre_fix_status_code, int)
            or not (100 <= contract.pre_fix_status_code <= 599)
        ):
            raise GeneratedTestValidationError(
                f"Contract '{contract.contract_id}' pre_fix_status_code must be an integer between 100 and 599."
            )


def _render_expected_json(
    template: dict[str, Any],
    context_placeholders: dict[str, str] | Any,
) -> str:
    items = []
    for key, value in template.items():
        if isinstance(value, str) and value in context_placeholders:
            ctx_key = context_placeholders[value]
            rendered_value = f'ctx[{ctx_key!r}]'
        else:
            rendered_value = repr(value)
        items.append(f'        {key!r}: {rendered_value},')
    return '{\n' + '\n'.join(items) + '\n    }'


def _is_django_uuid(value: Any) -> bool:
    """Return True only when value matches Django's lowercase UUIDConverter regex."""
    return isinstance(value, str) and bool(_DJANGO_UUID_RE.fullmatch(value))


def _build_concrete_url_for_invalid_uuid(
    route_template: str,
    path_kwargs: dict[str, str | int] | None,
) -> str | None:
    """Build a URL-encoded literal path when a <uuid:...> kwarg is intentionally invalid.

    Returns ``None`` whenever all <uuid:...> values are valid Django UUIDs (or
    no <uuid:...> converter is present) so existing ``reverse()`` generation
    stays unchanged.
    """
    if not path_kwargs:
        return None
    normalized = normalize_route(route_template)
    matches = list(_PATH_CONVERTER_RE.finditer(normalized))
    if not matches:
        return None

    has_invalid_uuid = any(
        match.group('converter') == 'uuid'
        and match.group('name') in path_kwargs
        and not _is_django_uuid(path_kwargs[match.group('name')])
        for match in matches
    )
    if not has_invalid_uuid:
        return None

    expected_names = {match.group('name') for match in matches}
    missing = sorted(expected_names - set(path_kwargs.keys()))
    if missing:
        raise GeneratedTestValidationError(
            f'Missing path_kwargs for route placeholder(s): {missing}.'
        )
    extra = sorted(set(path_kwargs.keys()) - expected_names)
    if extra:
        raise GeneratedTestValidationError(
            f'Unexpected path_kwargs not present in route template: {extra}.'
        )

    def _replace(match: re.Match[str]) -> str:
        raw_val = str(path_kwargs[match.group('name')])
        if raw_val in {'.', '..'}:
            raise GeneratedTestValidationError(
                f"Disallowed path traversal segment {raw_val!r} in path_kwargs[{match.group('name')!r}]."
            )
        return quote(raw_val, safe='')

    substituted = _PATH_CONVERTER_RE.sub(_replace, normalized)
    if '<' in substituted or '>' in substituted:
        raise GeneratedTestValidationError(
            f'Unresolved placeholder remains in route template: {normalized!r}.'
        )
    concrete_url = f'/{substituted}'
    if concrete_url.startswith('//') or _CONTROL_CHARS_RE.search(concrete_url):
        raise GeneratedTestValidationError(
            f'Generated concrete URL failed safety validation: {concrete_url!r}.'
        )
    return concrete_url


def _render_test_code(
    contract: TestContract,
    incident: dict[str, Any],
    mode: str,
    config: WorkflowConfig,
    *,
    effective_route: str | None = None,
) -> str:
    incident_id = incident['id']
    id_slug = str(incident_id) if incident_id is not None else 'unpersisted'
    contract_slug = _slugify(contract.contract_id, fallback='contract')
    func_name = f'test_{mode}_incident_{id_slug}_{contract_slug}'

    resolved_route = normalize_route(
        effective_route if effective_route is not None else contract.match.route
    )
    resolved_client = _resolve_test_client(contract)
    use_django_client = resolved_client == 'django'
    concrete_url = _build_concrete_url_for_invalid_uuid(
        resolved_route,
        contract.path_kwargs,
    )

    imports: list[str] = []
    if contract.forbidden_response_patterns:
        imports.append('import re')
    if use_django_client and contract.json_body is not None:
        imports.append('import json')
    imports.append('import pytest')
    if mode == 'reproduce' and contract.response_mode == 'exception' and contract.pre_fix_exception_import:
        imports.append(contract.pre_fix_exception_import)
    if use_django_client:
        if concrete_url is None:
            imports.extend(
                [
                    'from django.test import Client',
                    'from django.urls import reverse',
                    '',
                ]
            )
        else:
            imports.extend(
                [
                    'from django.test import Client',
                    '',
                ]
            )
    else:
        if concrete_url is None:
            imports.extend(
                [
                    'from django.urls import reverse',
                    'from rest_framework.test import APIClient',
                    '',
                ]
            )
        else:
            imports.extend(
                [
                    'from rest_framework.test import APIClient',
                    '',
                ]
            )

    if contract.requires_db:
        imports.append(config.fixture_import)
        if contract.auth_mode == 'test_user':
            imports.append('from bfl_local.runtime import create_test_user')
        if contract.multipart_upload is not None:
            imports.append('from bfl_local.runtime import build_synthetic_png_upload')
    elif contract.multipart_upload is not None:
        imports.append(config.runtime_import)
    else:
        imports.append('from bfl_local.runtime import disable_bfl_reporting')

    if contract.verify_no_partial_db and config.rollback_import:
        imports.append(config.rollback_import)

    lines = [
        f'# {config.generator_comment}',
        f'# Mode: {mode} | Contract: {contract.contract_id}',
        f'# Incident ID: {incident_id if incident_id is not None else "unknown"}',
        f'# Request ID: {_safe_comment_repr(incident["request_id"] or "none")}',
        f'# Match: {contract.match.method} {contract.match.route} ({contract.match.exception_type})',
        *(
            [f'# Effective route: {resolved_route} (tightened from {normalize_route(contract.match.route)})']
            if resolved_route != normalize_route(contract.match.route)
            else []
        ),
        '',
        *imports,
        '',
    ]

    if contract.requires_db:
        decorator = (
            '@pytest.mark.django_db(transaction=True)'
            if contract.uses_transaction
            else '@pytest.mark.django_db'
        )
        lines.extend(
            [
                decorator,
                f'def {func_name}(settings):',
                '    disable_bfl_reporting(settings)',
                f'    ctx = {config.fixture_fn}({contract.fixture_key!r})',
            ]
        )
    else:
        lines.extend(
            [
                f'def {func_name}():',
                '    disable_bfl_reporting()',
                "    ctx = {'path_kwargs': {}}",
            ]
        )

    if concrete_url is not None:
        url_line = f'    url = {concrete_url!r}'
    elif contract.path_kwargs is not None:
        kwargs_literal = repr(dict(sorted(contract.path_kwargs.items())))
        url_line = f'    url = reverse({contract.url_name!r}, kwargs={kwargs_literal})'
    else:
        url_line = f"    url = reverse({contract.url_name!r}, kwargs=ctx['path_kwargs'])"

    lines.extend(
        [
            url_line,
            '    client = Client()' if use_django_client else '    client = APIClient()',
        ]
    )
    if contract.auth_mode == 'test_user':
        lines.append('    client.force_login(create_test_user())')
    elif contract.auth_user_ctx_key is not None:
        lines.append(f'    client.force_login(ctx[{contract.auth_user_ctx_key!r}])')

    query_param_dict = _validate_query_params(
        contract.query_params,
        contract.request_method,
        contract.json_body,
    )
    upload_spec = validate_multipart_upload(
        contract.multipart_upload,
        request_method=contract.request_method,
        json_body=contract.json_body,
        query_params=contract.query_params,
        error_cls=GeneratedTestValidationError,
    )

    if upload_spec is not None:
        lines.extend(
            [
                '    payload = {',
                f"        {upload_spec['field_name']!r}: build_synthetic_png_upload(",
                f"            filename={upload_spec['filename']!r},",
                f"            width={upload_spec['width']},",
                f"            height={upload_spec['height']},",
                '        ),',
                '    }',
            ]
        )
        call_expr = (
            f'client.{contract.request_method}(url, data=payload)'
            if use_django_client
            else f"client.{contract.request_method}(url, payload, format='multipart')"
        )
    elif contract.json_body is not None:
        formatted_body = pprint.pformat(contract.json_body, indent=4, width=88, sort_dicts=False)
        indented_body = '\n'.join(
            f'    {line}' if idx > 0 else line
            for idx, line in enumerate(formatted_body.splitlines())
        )
        lines.append(f'    payload = {indented_body}')
        call_expr = (
            f"client.{contract.request_method}(url, data=json.dumps(payload), content_type='application/json')"
            if use_django_client
            else f"client.{contract.request_method}(url, payload, format='json')"
        )
    elif query_param_dict:
        formatted_params = pprint.pformat(
            query_param_dict, indent=4, width=88, sort_dicts=False
        )
        indented_params = '\n'.join(
            f'    {line}' if idx > 0 else line
            for idx, line in enumerate(formatted_params.splitlines())
        )
        lines.append(f'    query_params = {indented_params}')
        call_expr = f'client.{contract.request_method}(url, query_params)'
    else:
        call_expr = f'client.{contract.request_method}(url)'

    lines.append('')
    if contract.response_mode == 'drf_response':
        status_to_assert = (
            contract.pre_fix_status_code
            if mode == 'reproduce' and contract.pre_fix_status_code is not None
            else contract.expected_status
        )
        lines.extend(
            [
                f'    response = {call_expr}',
                '',
                f'    assert response.status_code == {status_to_assert}',
                '    assert response.data',
            ]
        )
        for pattern in contract.forbidden_response_patterns:
            if mode == 'reproduce':
                lines.append(f'    assert re.search({pattern!r}, str(response.data))')
            else:
                lines.append(f'    assert not re.search({pattern!r}, str(response.data))')
    elif mode == 'reproduce':
        lines.extend(
            [
                f'    with pytest.raises({contract.pre_fix_exception_name}):',
                f'        {call_expr}',
            ]
        )
    else:
        lines.extend(
            [
                f'    response = {call_expr}',
                '',
                f'    assert response.status_code == {contract.expected_status}',
            ]
        )
        if contract.expected_json_template is not None:
            rendered_json = _render_expected_json(
                contract.expected_json_template,
                config.context_placeholders,
            )
            data_expr = 'response.json()' if use_django_client else 'response.data'
            lines.append(f'    assert {data_expr} == {rendered_json}')
        elif contract.expected_list_spec is not None:
            spec = contract.expected_list_spec
            if use_django_client:
                lines.append('    response_data = response.json()')
                data_expr = 'response_data'
            else:
                data_expr = 'response.data'
            lines.append(f'    assert isinstance({data_expr}, list)')
            if 'min_length' in spec:
                lines.append(f"    assert len({data_expr}) >= {spec['min_length']}")
            for field_name, expected_val in (spec.get('item_equals') or {}).items():
                if expected_val is True or expected_val is False or expected_val is None:
                    lines.append(
                        f"    assert all(item[{field_name!r}] is {expected_val!r} for item in {data_expr})"
                    )
                else:
                    lines.append(
                        f"    assert all(item[{field_name!r}] == {expected_val!r} for item in {data_expr})"
                    )
            if 'values_field' in spec and 'ctx_key' in spec:
                vf = spec['values_field']
                ck = spec['ctx_key']
                lines.append(
                    f"    assert sorted(item[{vf!r}] for item in {data_expr}) == ctx[{ck!r}]"
                )
        elif not use_django_client:
            lines.append('    assert response.data')

    if contract.verify_no_partial_db and config.rollback_fn:
        lines.append('')
        lines.append(
            f'    {config.rollback_fn}('
            f'ctx, absent_skus={contract.absent_skus!r}, '
            f'preserved_sku={contract.preserved_sku!r})'
        )

    lines.append('')
    return '\n'.join(lines)


def _is_any_django_db_marker(decorator) -> bool:
    if isinstance(decorator, ast.Attribute):
        return (
            decorator.attr == 'django_db'
            and isinstance(decorator.value, ast.Attribute)
            and decorator.value.attr == 'mark'
            and isinstance(decorator.value.value, ast.Name)
            and decorator.value.value.id == 'pytest'
        )
    if isinstance(decorator, ast.Call):
        func = decorator.func
        return (
            isinstance(func, ast.Attribute)
            and func.attr == 'django_db'
            and isinstance(func.value, ast.Attribute)
            and func.value.attr == 'mark'
            and isinstance(func.value.value, ast.Name)
            and func.value.value.id == 'pytest'
        )
    return False


def _is_django_db_marker(decorator, expect_transaction: bool) -> bool:
    if isinstance(decorator, ast.Attribute):
        return not expect_transaction and _is_any_django_db_marker(decorator)
    if isinstance(decorator, ast.Call):
        if not _is_any_django_db_marker(decorator):
            return False
        tx_value = False
        for kw in decorator.keywords:
            if kw.arg == 'transaction' and isinstance(kw.value, ast.Constant):
                tx_value = bool(kw.value.value)
        return tx_value is expect_transaction
    return False


def validate_generated_test_code(code: str, contract: TestContract, mode: str):
    """Validate syntax, decorators, assertions, safety gates, and forbidden calls."""
    try:
        tree = ast.parse(code)
    except SyntaxError as exc:
        raise GeneratedTestValidationError(f'Generated code failed ast.parse: {exc}') from exc

    test_funcs = [
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name.startswith('test_')
    ]
    if len(test_funcs) != 1:
        raise GeneratedTestValidationError('Generated code must define exactly one test function.')
    func = test_funcs[0]

    arg_names = [a.arg for a in func.args.args]
    if contract.requires_db:
        if not any(
            _is_django_db_marker(dec, contract.uses_transaction)
            for dec in func.decorator_list
        ):
            raise GeneratedTestValidationError(
                'Generated test is missing the required @pytest.mark.django_db decorator.'
            )
    else:
        if any(_is_any_django_db_marker(dec) for dec in func.decorator_list):
            raise GeneratedTestValidationError(
                'Non-database generated test must not include @pytest.mark.django_db.'
            )
        if 'settings' in arg_names:
            raise GeneratedTestValidationError(
                'Non-database generated test must not require the pytest-django settings fixture.'
            )

    has_disable_bfl = False
    has_assert = False
    has_raises = False
    has_pattern_search = False
    has_force_login = False
    has_test_user_login = False
    for node in ast.walk(func):
        if isinstance(node, ast.Assert):
            has_assert = True
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                if node.func.id in _FORBIDDEN_CALL_NAMES:
                    raise GeneratedTestValidationError(
                        f'Forbidden call detected in generated test: {node.func.id}'
                    )
                if node.func.id == 'disable_bfl_reporting':
                    has_disable_bfl = True
            elif isinstance(node.func, ast.Attribute):
                if isinstance(node.func.value, ast.Name):
                    pair = (node.func.value.id, node.func.attr)
                    if pair in _FORBIDDEN_ATTR_CALLS:
                        raise GeneratedTestValidationError(
                            f'Forbidden call detected in generated test: {pair[0]}.{pair[1]}'
                        )
                    if pair == ('pytest', 'skip'):
                        raise GeneratedTestValidationError(
                            'Generated concrete test must not contain pytest.skip().'
                        )
                    if pair == ('pytest', 'raises'):
                        has_raises = True
                    if pair == ('re', 'search'):
                        has_pattern_search = True
                    if (
                        pair == ('client', 'force_login')
                        and contract.auth_user_ctx_key is not None
                        and len(node.args) == 1
                        and isinstance(node.args[0], ast.Subscript)
                        and isinstance(node.args[0].value, ast.Name)
                        and node.args[0].value.id == 'ctx'
                        and isinstance(node.args[0].slice, ast.Constant)
                        and node.args[0].slice.value == contract.auth_user_ctx_key
                    ):
                        has_force_login = True
                    if (
                        pair == ('client', 'force_login')
                        and contract.auth_mode == 'test_user'
                        and len(node.args) == 1
                        and isinstance(node.args[0], ast.Call)
                        and isinstance(node.args[0].func, ast.Name)
                        and node.args[0].func.id == 'create_test_user'
                        and not node.args[0].args
                        and not node.args[0].keywords
                    ):
                        has_test_user_login = True

    if not has_disable_bfl:
        raise GeneratedTestValidationError(
            'Generated test must call disable_bfl_reporting.'
        )
    if contract.auth_mode == 'test_user' and not has_test_user_login:
        raise GeneratedTestValidationError(
            'Generated test must authenticate with client.force_login(create_test_user()).'
        )
    if contract.auth_user_ctx_key is not None and not has_force_login:
        raise GeneratedTestValidationError(
            f"Generated test must authenticate with client.force_login(ctx[{contract.auth_user_ctx_key!r}])."
        )
    if contract.response_mode == 'drf_response':
        if not has_assert:
            raise GeneratedTestValidationError(
                'DRF-response test must contain at least one assert statement.'
            )
        if contract.forbidden_response_patterns and not has_pattern_search:
            raise GeneratedTestValidationError(
                'DRF-response test must check forbidden_response_patterns with re.search().'
            )
    elif mode == 'reproduce' and not has_raises:
        raise GeneratedTestValidationError(
            'Reproduce-mode test must assert the expected exception with pytest.raises().'
        )
    elif mode == 'regression' and not has_assert:
        raise GeneratedTestValidationError(
            'Regression-mode test must contain at least one assert statement.'
        )


def generate_test_for_incident(
    incident: dict[str, Any],
    mode: str = 'regression',
    contracts: dict[tuple[str, str, str], TestContract] | None = None,
    *,
    workflow_config: WorkflowConfig | None = None,
) -> GeneratedTest:
    """Match an incident to a declarative contract and emit a validated pytest file."""
    config = resolve_workflow_config(workflow_config)

    if mode not in SUPPORTED_MODES:
        raise ValueError(f"Mode must be one of {sorted(SUPPORTED_MODES)}.")

    contract, normalized = match_contract(incident, contracts=contracts)
    if contract.response_mode not in SUPPORTED_RESPONSE_MODES:
        raise GeneratedTestValidationError(
            f"Unsupported response_mode '{contract.response_mode}' on contract '{contract.contract_id}'."
        )
    _validate_contract_consistency(contract, config)

    # Validate explicit exception import safety on direct TestContract inputs too.
    if contract.pre_fix_exception_import:
        imp_stmt = contract.pre_fix_exception_import.strip()
        exc_name = (contract.pre_fix_exception_name or '').strip()
        model_exc_ok = is_allowed_exception_mapping(
            imp_stmt,
            exc_name,
            normalized['exception_type'],
            allowlist=config.model_exception_allowlist,
        )
        explicit_exc_ok = is_safe_explicit_exception_import(imp_stmt, exc_name)
        safe_re_match = _SAFE_EXC_IMPORT_RE.fullmatch(imp_stmt)
        if not model_exc_ok and not explicit_exc_ok:
            if not safe_re_match or (exc_name and exc_name != safe_re_match.group(1)):
                raise GeneratedTestValidationError(
                    f"Unsafe or disallowed pre_fix_exception_import on contract '{contract.contract_id}'."
                )

    if mode == 'reproduce' and contract.response_mode == 'exception':
        expected_exc = (contract.pre_fix_exception_name or '').strip()
        if not expected_exc:
            raise GeneratedTestValidationError(
                f"Contract '{contract.contract_id}' is missing pre_fix_exception_name for reproduce mode."
            )
        exact_match = expected_exc == normalized['exception_type']
        model_match = is_allowed_exception_mapping(
            contract.pre_fix_exception_import,
            expected_exc,
            normalized['exception_type'],
            allowlist=config.model_exception_allowlist,
        )
        if not exact_match and not model_match:
            raise GeneratedTestValidationError(
                f"Contract '{contract.contract_id}' expects pre_fix_exception_name "
                f"'{expected_exc}', which does not match incident exception_type "
                f"'{normalized['exception_type']}'."
            )
    if contract.response_mode == 'drf_response':
        if not contract.forbidden_response_patterns:
            raise GeneratedTestValidationError(
                f"DRF-response contract '{contract.contract_id}' must define at least one forbidden_response_pattern."
            )
        for pattern in contract.forbidden_response_patterns:
            try:
                re.compile(pattern)
            except re.error as exc:
                raise GeneratedTestValidationError(
                    f"Invalid forbidden_response_pattern on contract '{contract.contract_id}': {exc}"
                ) from exc
    _validate_query_params(
        contract.query_params,
        contract.request_method,
        contract.json_body,
    )
    validate_multipart_upload(
        contract.multipart_upload,
        request_method=contract.request_method,
        json_body=contract.json_body,
        query_params=contract.query_params,
        error_cls=GeneratedTestValidationError,
    )
    if contract.fixture_key not in config.fixture_builders:
        raise GeneratedTestValidationError(
            f"Unknown fixture key '{contract.fixture_key}' on contract '{contract.contract_id}'."
        )
    effective_route = verify_contract_url(
        contract,
        allow_uuid_tightening=(
            mode == 'regression' and normalized['exception_type'] == 'ValidationError'
        ),
    )

    code = _render_test_code(
        contract,
        normalized,
        mode,
        config,
        effective_route=effective_route,
    )
    validate_generated_test_code(code, contract, mode)

    id_slug = str(normalized['id']) if normalized['id'] is not None else 'unpersisted'
    contract_slug = _slugify(contract.contract_id, fallback='contract')
    filename = f'test_incident_{id_slug}_{contract_slug}_{mode}.py'
    return GeneratedTest(
        filename=filename,
        code=code,
        contract_id=contract.contract_id,
        mode=mode,
        effective_route=effective_route,
    )
