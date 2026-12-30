"""Validated, versioned JSON storage for developer-approved regression recipes.

Uses atomic writes, strict allowlist validation, duplicate-key rejection, and
explicit provenance tracking (discovered / inferred / developer_approved).
Never executes code from JSON, never stores secrets, and contains zero
benchmark-specific imports.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import tempfile
from typing import Any, Mapping

from .analyzer import redact_secret_text
from .models import (
    SUPPORTED_AUTH_MODES,
    ContractMatch,
    TestContract,
    WorkflowConfig,
    is_allowed_exception_mapping,
    is_safe_explicit_exception_import,
    resolve_workflow_config,
    validate_multipart_upload,
    validate_path_kwargs,
)

APPROVED_SCHEMA_VERSION = '1.0'
DEFAULT_APPROVED_STORE_PATH = Path('.bfl/approved_contracts.json')

_CONTRACT_ID_RE = re.compile(r'^[a-z0-9][a-z0-9_-]{1,79}$')
_METHOD_RE = re.compile(r'^[A-Z]+$')
_EXC_NAME_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*$')
_SAFE_EXC_IMPORT_RE = re.compile(
    r'^from (?:django\.db|django\.core\.exceptions|rest_framework\.exceptions) '
    r'import ([A-Za-z_][A-Za-z0-9_]*)$'
)
_CONTROL_CHARS_RE = re.compile(r'[\x00-\x1f\x7f]+')

_SUPPORTED_RESPONSE_MODES = frozenset({'exception', 'drf_response'})
_SUPPORTED_TEST_CLIENTS = frozenset({'auto', 'drf', 'django'})
_SUPPORTED_REQUEST_METHODS = frozenset({'get', 'post', 'put', 'patch', 'delete'})
_VALID_PROVENANCE = frozenset({'discovered', 'inferred', 'developer_approved'})

_ALLOWED_STORE_KEYS = frozenset({'schema_version', 'policies', 'contracts'})
_ALLOWED_MATCH_KEYS = frozenset({'method', 'route', 'exception_type'})
_ALLOWED_CONTRACT_KEYS = frozenset(
    {
        'contract_id',
        'match',
        'url_name',
        'fixture_key',
        'requires_db',
        'uses_transaction',
        'request_method',
        'query_params',
        'json_body',
        'multipart_upload',
        'pre_fix_exception_import',
        'pre_fix_exception_name',
        'expected_status',
        'pre_fix_status_code',
        'expected_json_template',
        'verify_no_partial_db',
        'absent_skus',
        'preserved_sku',
        'response_mode',
        'forbidden_response_patterns',
        'expected_list_spec',
        'test_client',
        'auth_user_ctx_key',
        'path_kwargs',
        'auth_mode',
        'provenance',
    }
)
_ALLOWED_LIST_SPEC_KEYS = frozenset(
    {'min_length', 'item_equals', 'values_field', 'ctx_key'}
)
_SIMPLE_FIELD_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*$')
ALLOWED_POLICIES: dict[str, frozenset[str]] = {
    'duplicate_record_policy': frozenset({'reject_whole_batch', 'skip_duplicates', 'upsert'}),
    'missing_field_policy': frozenset({'return_400', 'return_422'}),
    'credential_redaction_policy': frozenset({'strip_credential', 'replace_with_redacted'}),
    'db_isolation_policy': frozenset({'transaction_on_atomic_db_error', 'default'}),
}


class ApprovedStoreError(ValueError):
    """Raised when approved contract storage is invalid, corrupt, or conflicts."""


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ApprovedStoreError(f'Duplicate JSON key detected: {key!r}.')
        obj[key] = value
    return obj


def _assert_no_secrets(value: Any, path: str) -> None:
    if isinstance(value, str):
        _, had_secret = redact_secret_text(value)
        if had_secret:
            raise ApprovedStoreError(
                f'Secret-like literal rejected in approved recipe field {path!r}.'
            )
    elif isinstance(value, dict):
        for k, v in value.items():
            _assert_no_secrets(k, f'{path}.<key>')
            _assert_no_secrets(v, f'{path}.{k}')
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            _assert_no_secrets(item, f'{path}[{idx}]')


def _require_str(value: Any, field: str, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise ApprovedStoreError(f'{field} must be a string.')
    if _CONTROL_CHARS_RE.search(value):
        raise ApprovedStoreError(f'{field} must not contain control characters.')
    if not allow_empty and not value.strip():
        raise ApprovedStoreError(f'{field} must not be empty.')
    return value


def _require_bool(value: Any, field: str) -> bool:
    if not isinstance(value, bool):
        raise ApprovedStoreError(f'{field} must be a boolean.')
    return value


def _require_int(value: Any, field: str, *, minimum: int = 100, maximum: int = 599) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ApprovedStoreError(f'{field} must be an integer.')
    if not (minimum <= value <= maximum):
        raise ApprovedStoreError(f'{field} must be between {minimum} and {maximum}.')
    return value


def validate_policies(policies: Any) -> dict[str, str]:
    if not isinstance(policies, dict):
        raise ApprovedStoreError('policies must be a JSON object.')
    validated: dict[str, str] = {}
    for key, value in policies.items():
        if key not in ALLOWED_POLICIES:
            raise ApprovedStoreError(f'Unknown project policy key: {key!r}.')
        if not isinstance(value, str) or value not in ALLOWED_POLICIES[key]:
            raise ApprovedStoreError(
                f'Invalid value for policy {key!r}; allowed: {sorted(ALLOWED_POLICIES[key])}.'
            )
        validated[key] = value
    return validated


def validate_approved_recipe(
    recipe: Any,
    *,
    workflow_config: WorkflowConfig | None = None,
) -> dict[str, Any]:
    """Strictly validate one approved JSON recipe and return its normalized dict."""
    config = resolve_workflow_config(workflow_config)

    if not isinstance(recipe, dict):
        raise ApprovedStoreError('Approved recipe must be a JSON object.')
    unknown = set(recipe.keys()) - _ALLOWED_CONTRACT_KEYS
    if unknown:
        raise ApprovedStoreError(f'Unexpected recipe field(s): {sorted(unknown)}.')

    contract_id = _require_str(recipe.get('contract_id'), 'contract_id').strip()
    if not _CONTRACT_ID_RE.fullmatch(contract_id):
        raise ApprovedStoreError(
            'contract_id must match ^[a-z0-9][a-z0-9_-]{1,79}$.'
        )

    raw_match = recipe.get('match')
    if not isinstance(raw_match, dict):
        raise ApprovedStoreError('match must be a JSON object.')
    if set(raw_match.keys()) != _ALLOWED_MATCH_KEYS:
        raise ApprovedStoreError(
            f'match must contain exactly {sorted(_ALLOWED_MATCH_KEYS)}.'
        )
    method = _require_str(raw_match['method'], 'match.method').strip().upper()
    if not _METHOD_RE.fullmatch(method):
        raise ApprovedStoreError('match.method must contain only ASCII letters.')
    route = _require_str(raw_match['route'], 'match.route').strip().lstrip('/')
    if '?' in route or '#' in route:
        raise ApprovedStoreError('match.route must not contain query strings or fragments.')
    exception_type = _require_str(raw_match['exception_type'], 'match.exception_type').strip()
    if not _EXC_NAME_RE.fullmatch(exception_type):
        raise ApprovedStoreError('match.exception_type must be a valid identifier.')

    url_name = _require_str(recipe.get('url_name'), 'url_name').strip()
    fixture_key = _require_str(recipe.get('fixture_key'), 'fixture_key').strip()
    if fixture_key not in config.fixture_builders:
        raise ApprovedStoreError(
            f"Unknown fixture_key {fixture_key!r}; must be in configured fixture_builders."
        )

    requires_db = _require_bool(recipe.get('requires_db', True), 'requires_db')
    uses_transaction = _require_bool(recipe.get('uses_transaction', False), 'uses_transaction')
    request_method = _require_str(recipe.get('request_method'), 'request_method').strip().lower()
    if request_method not in _SUPPORTED_REQUEST_METHODS:
        raise ApprovedStoreError(
            f'request_method must be one of {sorted(_SUPPORTED_REQUEST_METHODS)}.'
        )

    raw_qparams = recipe.get('query_params', [])
    if not isinstance(raw_qparams, list):
        raise ApprovedStoreError('query_params must be a list of [key, value] pairs.')
    query_params: list[list[str]] = []
    for entry in raw_qparams:
        if not (isinstance(entry, list) and len(entry) == 2):
            raise ApprovedStoreError('Each query_params entry must be a 2-item list.')
        k = _require_str(entry[0], 'query_params key')
        v = _require_str(entry[1], 'query_params value', allow_empty=True)
        query_params.append([k, v])

    json_body = recipe.get('json_body')
    if json_body is not None and not isinstance(json_body, dict):
        raise ApprovedStoreError('json_body must be a JSON object or null.')

    multipart_upload = validate_multipart_upload(
        recipe.get('multipart_upload'),
        request_method=request_method,
        json_body=json_body,
        query_params=query_params,
        error_cls=ApprovedStoreError,
    )

    pre_fix_import = _require_str(
        recipe.get('pre_fix_exception_import', ''),
        'pre_fix_exception_import',
        allow_empty=True,
    ).strip()
    pre_fix_name = _require_str(
        recipe.get('pre_fix_exception_name', ''),
        'pre_fix_exception_name',
        allow_empty=True,
    ).strip()

    allowlisted_model_exc = is_allowed_exception_mapping(
        pre_fix_import,
        pre_fix_name,
        exception_type,
        allowlist=config.model_exception_allowlist,
    )
    allowlisted_explicit_exc = is_safe_explicit_exception_import(
        pre_fix_import,
        pre_fix_name,
    )
    if not allowlisted_model_exc and not allowlisted_explicit_exc:
        if pre_fix_import:
            imp_match = _SAFE_EXC_IMPORT_RE.fullmatch(pre_fix_import)
            if not imp_match:
                raise ApprovedStoreError(
                    'pre_fix_exception_import must be empty, import from django.db, '
                    'django.core.exceptions, or rest_framework.exceptions, or match an '
                    'explicitly allowlisted exception.'
                )
            if pre_fix_name and pre_fix_name != imp_match.group(1):
                raise ApprovedStoreError(
                    'pre_fix_exception_name must match the symbol imported by '
                    'pre_fix_exception_import.'
                )
        if pre_fix_name and not _EXC_NAME_RE.fullmatch(pre_fix_name):
            raise ApprovedStoreError('pre_fix_exception_name must be a valid identifier.')

    expected_status = _require_int(recipe.get('expected_status'), 'expected_status')
    expected_json = recipe.get('expected_json_template')
    if expected_json is not None and not isinstance(expected_json, dict):
        raise ApprovedStoreError('expected_json_template must be a JSON object or null.')

    verify_no_partial_db = _require_bool(
        recipe.get('verify_no_partial_db', False),
        'verify_no_partial_db',
    )
    raw_absent = recipe.get('absent_skus', [])
    if not isinstance(raw_absent, list) or not all(
        isinstance(s, str) and s.strip() for s in raw_absent
    ):
        raise ApprovedStoreError('absent_skus must be a list of non-empty strings.')
    absent_skus = [s.strip() for s in raw_absent]

    raw_preserved = recipe.get('preserved_sku')
    if raw_preserved is not None:
        preserved_sku = _require_str(raw_preserved, 'preserved_sku').strip()
    else:
        preserved_sku = None

    # Consistency validation for non-database recipes.
    if not requires_db:
        if uses_transaction:
            raise ApprovedStoreError(
                'requires_db=false cannot be combined with uses_transaction=true.'
            )
        if verify_no_partial_db or absent_skus or preserved_sku is not None:
            raise ApprovedStoreError(
                'requires_db=false cannot be combined with DB rollback assertions.'
            )
        if fixture_key != 'no_fixture':
            raise ApprovedStoreError(
                "requires_db=false requires fixture_key='no_fixture'."
            )
        if pre_fix_import.startswith('from django.db '):
            raise ApprovedStoreError(
                'requires_db=false cannot be combined with django.db exceptions.'
            )
        if allowlisted_model_exc:
            raise ApprovedStoreError(
                'requires_db=false cannot be combined with a Django model exception.'
            )

    response_mode = _require_str(recipe.get('response_mode', 'exception'), 'response_mode').strip()
    if response_mode not in _SUPPORTED_RESPONSE_MODES:
        raise ApprovedStoreError(
            f'response_mode must be one of {sorted(_SUPPORTED_RESPONSE_MODES)}.'
        )

    raw_patterns = recipe.get('forbidden_response_patterns', [])
    if not isinstance(raw_patterns, list) or not all(
        isinstance(p, str) and p for p in raw_patterns
    ):
        raise ApprovedStoreError('forbidden_response_patterns must be a list of regex strings.')
    for pattern in raw_patterns:
        try:
            re.compile(pattern)
        except re.error as exc:
            raise ApprovedStoreError(f'Invalid regex in forbidden_response_patterns: {exc}') from exc

    if response_mode == 'drf_response' and not raw_patterns:
        raise ApprovedStoreError(
            'drf_response recipes must include at least one forbidden_response_patterns entry.'
        )

    raw_test_client = recipe.get('test_client', 'auto')
    test_client = _require_str(raw_test_client, 'test_client').strip().lower()
    if test_client not in _SUPPORTED_TEST_CLIENTS:
        raise ApprovedStoreError(
            f'test_client must be one of {sorted(_SUPPORTED_TEST_CLIENTS)}.'
        )
    if test_client == 'django' and response_mode == 'drf_response':
        raise ApprovedStoreError(
            "test_client='django' cannot be combined with response_mode='drf_response'."
        )

    raw_auth_key = recipe.get('auth_user_ctx_key')
    auth_user_ctx_key: str | None = None
    if raw_auth_key is not None:
        auth_user_ctx_key = _require_str(raw_auth_key, 'auth_user_ctx_key').strip()
        if not _SIMPLE_FIELD_RE.fullmatch(auth_user_ctx_key):
            raise ApprovedStoreError(
                'auth_user_ctx_key must be a valid identifier.'
            )
        if not requires_db:
            raise ApprovedStoreError(
                'auth_user_ctx_key requires requires_db=true.'
            )
        if fixture_key == 'no_fixture':
            raise ApprovedStoreError(
                "auth_user_ctx_key cannot be used with fixture_key='no_fixture'."
            )

    path_kwargs = validate_path_kwargs(
        recipe.get('path_kwargs'),
        error_cls=ApprovedStoreError,
    )

    raw_auth_mode = recipe.get('auth_mode')
    if raw_auth_mode is None:
        auth_mode = 'fixture' if auth_user_ctx_key is not None else 'none'
    else:
        auth_mode = _require_str(raw_auth_mode, 'auth_mode').strip().lower()
    if auth_mode not in SUPPORTED_AUTH_MODES:
        raise ApprovedStoreError(
            f'auth_mode must be one of {sorted(SUPPORTED_AUTH_MODES)}.'
        )
    if auth_mode == 'test_user':
        if not requires_db:
            raise ApprovedStoreError('auth_mode=test_user requires requires_db=true.')
        if auth_user_ctx_key is not None:
            raise ApprovedStoreError(
                "auth_mode='test_user' cannot be combined with auth_user_ctx_key."
            )
    elif auth_mode == 'fixture' and auth_user_ctx_key is None:
        raise ApprovedStoreError(
            "auth_mode='fixture' requires auth_user_ctx_key."
        )

    raw_pre_fix_status = recipe.get('pre_fix_status_code')
    pre_fix_status_code: int | None = None
    if raw_pre_fix_status is not None:
        if response_mode != 'drf_response':
            raise ApprovedStoreError(
                'pre_fix_status_code is supported only for drf_response recipes.'
            )
        pre_fix_status_code = _require_int(raw_pre_fix_status, 'pre_fix_status_code')

    raw_list_spec = recipe.get('expected_list_spec')
    expected_list_spec: dict[str, Any] | None = None
    if raw_list_spec is not None:
        if expected_json is not None:
            raise ApprovedStoreError(
                'expected_list_spec cannot be combined with expected_json_template.'
            )
        if not isinstance(raw_list_spec, dict):
            raise ApprovedStoreError('expected_list_spec must be a JSON object or null.')
        unknown_ls = set(raw_list_spec.keys()) - _ALLOWED_LIST_SPEC_KEYS
        if unknown_ls:
            raise ApprovedStoreError(
                f'Unexpected expected_list_spec field(s): {sorted(unknown_ls)}.'
            )
        spec: dict[str, Any] = {}
        if 'min_length' in raw_list_spec:
            spec['min_length'] = _require_int(
                raw_list_spec['min_length'],
                'expected_list_spec.min_length',
                minimum=1,
                maximum=10_000,
            )
        if 'item_equals' in raw_list_spec:
            raw_eq = raw_list_spec['item_equals']
            if not isinstance(raw_eq, dict) or not raw_eq:
                raise ApprovedStoreError(
                    'expected_list_spec.item_equals must be a non-empty JSON object.'
                )
            validated_eq: dict[str, Any] = {}
            for ek, ev in raw_eq.items():
                if not isinstance(ek, str) or not _SIMPLE_FIELD_RE.fullmatch(ek):
                    raise ApprovedStoreError(
                        f'Invalid field name in expected_list_spec.item_equals: {ek!r}.'
                    )
                if ev is not None and not isinstance(ev, (bool, int, str)):
                    raise ApprovedStoreError(
                        'expected_list_spec.item_equals values must be bool, int, str, or null.'
                    )
                validated_eq[ek] = ev
            spec['item_equals'] = dict(sorted(validated_eq.items()))
        has_vf = 'values_field' in raw_list_spec
        has_ck = 'ctx_key' in raw_list_spec
        if has_vf != has_ck:
            raise ApprovedStoreError(
                'expected_list_spec.values_field and ctx_key must be provided together.'
            )
        if has_vf:
            vf = _require_str(raw_list_spec['values_field'], 'expected_list_spec.values_field')
            ck = _require_str(raw_list_spec['ctx_key'], 'expected_list_spec.ctx_key')
            if not _SIMPLE_FIELD_RE.fullmatch(vf) or not _SIMPLE_FIELD_RE.fullmatch(ck):
                raise ApprovedStoreError(
                    'expected_list_spec.values_field and ctx_key must be valid identifiers.'
                )
            spec['values_field'] = vf
            spec['ctx_key'] = ck
        if not spec:
            raise ApprovedStoreError('expected_list_spec must specify at least one assertion.')
        expected_list_spec = spec

    raw_prov = recipe.get('provenance', {})
    if not isinstance(raw_prov, dict):
        raise ApprovedStoreError('provenance must be a JSON object.')
    provenance: dict[str, str] = {}
    for pk, pv in raw_prov.items():
        if not isinstance(pk, str) or pv not in _VALID_PROVENANCE:
            raise ApprovedStoreError(
                f'Invalid provenance entry {pk!r}: must be one of {sorted(_VALID_PROVENANCE)}.'
            )
        provenance[pk] = pv

    normalized: dict[str, Any] = {
        'contract_id': contract_id,
        'match': {
            'method': method,
            'route': route,
            'exception_type': exception_type,
        },
        'url_name': url_name,
        'fixture_key': fixture_key,
        'uses_transaction': uses_transaction,
        'request_method': request_method,
        'query_params': query_params,
        'json_body': json_body,
        'pre_fix_exception_import': pre_fix_import,
        'pre_fix_exception_name': pre_fix_name,
        'expected_status': expected_status,
        'expected_json_template': expected_json,
        'verify_no_partial_db': verify_no_partial_db,
        'absent_skus': absent_skus,
        'preserved_sku': preserved_sku,
        'response_mode': response_mode,
        'forbidden_response_patterns': list(raw_patterns),
        'provenance': dict(sorted(provenance.items())),
    }
    if expected_list_spec is not None:
        normalized['expected_list_spec'] = expected_list_spec
    if 'requires_db' in recipe or not requires_db:
        normalized['requires_db'] = requires_db
    if multipart_upload is not None:
        normalized['multipart_upload'] = multipart_upload
    if pre_fix_status_code is not None:
        normalized['pre_fix_status_code'] = pre_fix_status_code
    if 'test_client' in recipe or test_client != 'auto':
        normalized['test_client'] = test_client
    if auth_user_ctx_key is not None:
        normalized['auth_user_ctx_key'] = auth_user_ctx_key
    if path_kwargs is not None:
        normalized['path_kwargs'] = path_kwargs
    if 'auth_mode' in recipe or (auth_mode == 'test_user'):
        normalized['auth_mode'] = auth_mode

    # Reject secret-like literals in all non-regex fields.
    secret_check_copy = {
        k: v for k, v in normalized.items() if k != 'forbidden_response_patterns'
    }
    _assert_no_secrets(secret_check_copy, 'recipe')
    return normalized


def recipe_to_test_contract(
    recipe: dict[str, Any],
    *,
    workflow_config: WorkflowConfig | None = None,
) -> TestContract:
    """Convert a validated approved JSON recipe into a frozen TestContract."""
    norm = validate_approved_recipe(recipe, workflow_config=workflow_config)
    m = norm['match']
    return TestContract(
        contract_id=norm['contract_id'],
        match=ContractMatch(
            method=m['method'],
            route=m['route'],
            exception_type=m['exception_type'],
        ),
        url_name=norm['url_name'],
        fixture_key=norm['fixture_key'],
        uses_transaction=norm['uses_transaction'],
        request_method=norm['request_method'],
        query_params=tuple((k, v) for k, v in norm['query_params']),
        json_body=norm['json_body'],
        pre_fix_exception_import=norm['pre_fix_exception_import'],
        pre_fix_exception_name=norm['pre_fix_exception_name'],
        expected_status=norm['expected_status'],
        expected_json_template=norm['expected_json_template'],
        verify_no_partial_db=norm['verify_no_partial_db'],
        absent_skus=tuple(norm['absent_skus']),
        preserved_sku=norm['preserved_sku'],
        response_mode=norm['response_mode'],
        forbidden_response_patterns=tuple(norm['forbidden_response_patterns']),
        expected_list_spec=norm.get('expected_list_spec'),
        requires_db=norm.get('requires_db', True),
        multipart_upload=norm.get('multipart_upload'),
        pre_fix_status_code=norm.get('pre_fix_status_code'),
        test_client=norm.get('test_client', 'auto'),
        auth_user_ctx_key=norm.get('auth_user_ctx_key'),
        path_kwargs=norm.get('path_kwargs'),
        auth_mode=norm.get('auth_mode', 'fixture' if norm.get('auth_user_ctx_key') else 'none'),
    )


def _empty_store() -> dict[str, Any]:
    return {
        'schema_version': APPROVED_SCHEMA_VERSION,
        'policies': {},
        'contracts': [],
    }


def load_approved_store(
    path: str | Path = DEFAULT_APPROVED_STORE_PATH,
    *,
    workflow_config: WorkflowConfig | None = None,
) -> dict[str, Any]:
    """Load and strictly validate an approved recipes store file."""
    store_path = Path(path)
    if not store_path.exists():
        return _empty_store()
    try:
        raw_text = store_path.read_text(encoding='utf-8')
        data = json.loads(raw_text, object_pairs_hook=_reject_duplicate_json_keys)
    except ApprovedStoreError:
        raise
    except (OSError, ValueError) as exc:
        raise ApprovedStoreError(f'Unable to parse approved store JSON: {exc}') from exc

    if not isinstance(data, dict):
        raise ApprovedStoreError('Approved store root must be a JSON object.')
    unknown = set(data.keys()) - _ALLOWED_STORE_KEYS
    if unknown:
        raise ApprovedStoreError(f'Unexpected store field(s): {sorted(unknown)}.')
    if data.get('schema_version') != APPROVED_SCHEMA_VERSION:
        raise ApprovedStoreError(
            f"Unsupported store schema_version: {data.get('schema_version')!r} "
            f'(expected {APPROVED_SCHEMA_VERSION!r}).'
        )

    policies = validate_policies(data.get('policies', {}))
    raw_contracts = data.get('contracts', [])
    if not isinstance(raw_contracts, list):
        raise ApprovedStoreError('contracts must be a JSON list.')

    validated_contracts: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    seen_keys: set[tuple[str, str, str]] = set()
    for item in raw_contracts:
        norm = validate_approved_recipe(item, workflow_config=workflow_config)
        cid = norm['contract_id']
        m = norm['match']
        match_key = (m['method'], m['route'], m['exception_type'])
        if cid in seen_ids:
            raise ApprovedStoreError(f'Duplicate contract_id in store: {cid!r}.')
        if match_key in seen_keys:
            raise ApprovedStoreError(
                f'Duplicate match key in store: {match_key!r}.'
            )
        seen_ids.add(cid)
        seen_keys.add(match_key)
        validated_contracts.append(norm)

    return {
        'schema_version': APPROVED_SCHEMA_VERSION,
        'policies': dict(sorted(policies.items())),
        'contracts': validated_contracts,
    }


def _atomic_write_json(store_path: Path, data: dict[str, Any]) -> None:
    store_path.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(data, indent=2, sort_keys=True) + '\n'
    fd, tmp_name = tempfile.mkstemp(
        dir=str(store_path.parent),
        prefix='.approved_contracts_',
        suffix='.tmp',
    )
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as handle:
            handle.write(serialized)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, store_path)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def save_approved_contract(
    recipe: dict[str, Any],
    *,
    path: str | Path = DEFAULT_APPROVED_STORE_PATH,
    policies: dict[str, str] | None = None,
    allow_replace: bool = False,
    workflow_config: WorkflowConfig | None = None,
) -> dict[str, Any]:
    """Validate and atomically persist an approved recipe while preserving others."""
    store_path = Path(path)
    store = load_approved_store(store_path, workflow_config=workflow_config)
    norm = validate_approved_recipe(recipe, workflow_config=workflow_config)
    m = norm['match']
    new_key = (m['method'], m['route'], m['exception_type'])

    updated_contracts: list[dict[str, Any]] = []
    replaced = False
    for existing in store['contracts']:
        em = existing['match']
        existing_key = (em['method'], em['route'], em['exception_type'])
        if existing['contract_id'] == norm['contract_id'] or existing_key == new_key:
            if not allow_replace:
                raise ApprovedStoreError(
                    f"Recipe already approved for '{existing['contract_id']}' "
                    f'({existing_key[0]} {existing_key[1]} {existing_key[2]}). '
                    'Use --replace to overwrite explicitly.'
                )
            replaced = True
            continue
        updated_contracts.append(existing)

    updated_contracts.append(norm)
    updated_contracts.sort(key=lambda c: c['contract_id'])

    merged_policies = dict(store['policies'])
    if policies:
        merged_policies.update(validate_policies(policies))

    updated_store = {
        'schema_version': APPROVED_SCHEMA_VERSION,
        'policies': dict(sorted(merged_policies.items())),
        'contracts': updated_contracts,
    }
    _atomic_write_json(store_path, updated_store)
    return {'replaced': replaced, 'store': updated_store, 'recipe': norm}


def load_approved_contracts_by_key(
    path: str | Path = DEFAULT_APPROVED_STORE_PATH,
    *,
    include_registry: bool = False,
    base_contracts: Mapping[tuple[str, str, str], TestContract] | None = None,
    workflow_config: WorkflowConfig | None = None,
) -> dict[tuple[str, str, str], TestContract]:
    """Load approved JSON recipes as TestContract map, optionally merged with base_contracts."""
    if include_registry and base_contracts is None:
        raise ApprovedStoreError(
            'base_contracts must be supplied explicitly when include_registry=True.'
        )
    store = load_approved_store(path, workflow_config=workflow_config)
    contracts: dict[tuple[str, str, str], TestContract] = (
        dict(base_contracts) if include_registry and base_contracts is not None else {}
    )
    for recipe in store['contracts']:
        contract = recipe_to_test_contract(recipe, workflow_config=workflow_config)
        key = (
            contract.match.method.upper(),
            contract.match.route.lstrip('/'),
            contract.match.exception_type,
        )
        contracts[key] = contract
    return contracts
