"""Deterministic, read-only incident-guided draft contract builder.

Combines validated incident metadata with static analyzer output
(`bfl_local.analyzer.analyze_django_app`) to produce a structured,
reviewable draft testing recipe with explicit field-level confidence:
- ``discovered``: directly supported by source code or analyzer metadata.
- ``inferred``: reasonable hypothesis with stated supporting evidence.
- ``needs_decision``: information that cannot safely be determined automatically.

IMPORTANT: Draft construction NEVER imports or reads host contract registries.
Comparison against existing contracts exists solely in the separate evaluation
helper `compare_draft_with_existing_contracts()`.
"""

from __future__ import annotations

import re
from typing import Any
import uuid

from .analyzer import analyze_django_app, redact_secret_text

DRAFT_SCHEMA_VERSION = '1.0'

_METHOD_RE = re.compile(r'^[A-Za-z]+$')
_EXC_TYPE_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_.]*$')
_CONTROL_CHARS_RE = re.compile(r'[\x00-\x1f\x7f]+')
_WRITE_METHODS = frozenset({'POST', 'PUT', 'PATCH'})
_ALLOWED_INPUT_KEYS = frozenset({'id', 'request_id', 'method', 'route', 'exception_type'})
_GENERIC_CREDENTIAL_PATTERN = r'(?i)\bapi_key\s*=\s*(?!\[REDACTED\](?![A-Za-z0-9_]))\S+'


class InvalidDraftIncidentError(ValueError):
    """Raised when incident metadata supplied to the draft builder is invalid."""


def _field_entry(
    status: str,
    value: Any,
    *,
    evidence: list[str] | tuple[str, ...] = (),
    source: str | None = None,
    note: str = '',
) -> dict[str, Any]:
    return {
        'status': status,
        'value': value,
        'evidence': list(evidence),
        'source': source,
        'note': note,
    }


def _normalize_route(raw_route: str) -> str:
    return raw_route.strip().lstrip('/')


def validate_draft_incident_input(incident: Any) -> dict[str, Any]:
    """Strictly validate incident metadata without allowing executable expressions."""
    if not isinstance(incident, dict):
        raise InvalidDraftIncidentError('Incident metadata must be a JSON object.')

    raw_method = incident.get('method')
    if not isinstance(raw_method, str) or not raw_method.strip():
        raise InvalidDraftIncidentError('method must be a non-empty string.')
    method = raw_method.strip().upper()
    if not _METHOD_RE.fullmatch(method):
        raise InvalidDraftIncidentError('method must contain only ASCII letters.')

    raw_route = incident.get('route')
    if not isinstance(raw_route, str) or not raw_route.strip():
        raise InvalidDraftIncidentError('route must be a non-empty string.')
    if _CONTROL_CHARS_RE.search(raw_route) or '?' in raw_route or '#' in raw_route:
        raise InvalidDraftIncidentError(
            'route must be a canonical route template without query strings, fragments, or control characters.'
        )
    route = _normalize_route(raw_route)

    raw_exc = incident.get('exception_type')
    if not isinstance(raw_exc, str) or not raw_exc.strip():
        raise InvalidDraftIncidentError('exception_type must be a non-empty string.')
    exception_type = raw_exc.strip()
    if not _EXC_TYPE_RE.fullmatch(exception_type):
        raise InvalidDraftIncidentError(
            'exception_type must be a valid Python identifier or dotted name.'
        )

    raw_id = incident.get('id')
    if raw_id is None:
        incident_id = None
    elif isinstance(raw_id, int) and not isinstance(raw_id, bool) and raw_id >= 0:
        incident_id = raw_id
    else:
        raise InvalidDraftIncidentError('id must be a non-negative integer or null.')

    raw_req_id = incident.get('request_id')
    if raw_req_id is None:
        request_id = None
    elif isinstance(raw_req_id, str):
        stripped = raw_req_id.strip()
        if not stripped:
            request_id = None
        else:
            try:
                request_id = str(uuid.UUID(stripped))
            except ValueError as exc:
                raise InvalidDraftIncidentError(
                    'request_id must be a valid UUID string or null.'
                ) from exc
    else:
        raise InvalidDraftIncidentError('request_id must be a valid UUID string or null.')

    # Ignore any extra untrusted keys (e.g., exception_message, stack_trace, payloads)
    # so arbitrary text cannot influence contract discovery or leak into output.
    return {
        'id': incident_id,
        'request_id': request_id,
        'method': method,
        'route': route,
        'exception_type': exception_type,
    }


def _match_endpoint(
    incident: dict[str, Any],
    analysis: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    method = incident['method']
    route = incident['route']
    exc_type = incident['exception_type']
    endpoints = analysis.get('endpoints', [])
    api_exceptions = analysis.get('api_exceptions', {})

    exact_matches = [
        ep
        for ep in endpoints
        if str(ep.get('method', '')).upper() == method
        and _normalize_route(str(ep.get('route', ''))) == route
    ]
    if len(exact_matches) == 0:
        route_only = [
            ep
            for ep in endpoints
            if _normalize_route(str(ep.get('route', ''))) == route
        ]
        if route_only:
            other_methods = sorted({ep['method'] for ep in route_only})
            reason = (
                f"Route '{route}' exists, but only for HTTP method(s): "
                f"{', '.join(other_methods)} (incident reported {method})."
            )
        else:
            reason = f"No discovered endpoint matches {method} {route}."
        return (
            {
                'matched': False,
                'status': 'unmatched',
                'reason': reason,
                'exception_match': 'not_checked',
                'candidates': [
                    {
                        'method': ep['method'],
                        'route': ep['route'],
                        'url_name': ep['url_name'],
                        'view_name': ep['view']['name'],
                    }
                    for ep in route_only
                ],
            },
            None,
        )

    if len(exact_matches) > 1:
        return (
            {
                'matched': False,
                'status': 'ambiguous',
                'reason': (
                    f"Multiple discovered endpoints match {method} {route}; "
                    'refusing to guess which handler owns the incident.'
                ),
                'exception_match': 'not_checked',
                'candidates': [
                    {
                        'method': ep['method'],
                        'route': ep['route'],
                        'url_name': ep['url_name'],
                        'view_name': ep['view']['name'],
                    }
                    for ep in exact_matches
                ],
            },
            None,
        )

    ep = exact_matches[0]
    raised = set(ep.get('exceptions_raised', ()))
    if exc_type in api_exceptions and exc_type in raised:
        exc_match = 'direct_api_exception'
    elif exc_type in raised:
        exc_match = 'direct_raise'
    elif exc_type in api_exceptions:
        exc_match = 'known_api_exception_not_direct'
    else:
        exc_match = 'not_statically_proven'

    return (
        {
            'matched': True,
            'status': 'matched',
            'reason': f"Unique route/method match for {method} {route}.",
            'exception_match': exc_match,
            'candidates': [],
        },
        ep,
    )


def _source_ref(ep: dict[str, Any]) -> str | None:
    view = ep.get('view', {})
    src = view.get('source_file')
    line = view.get('line')
    if src and isinstance(line, int):
        return f'{src}:{line}'
    return src


def _suggest_invalid_uuid_path_kwargs(
    path_converters: list[dict[str, Any]],
    model_labels: list[str],
    models_map: dict[str, dict[str, Any]],
    exc_type: str,
) -> tuple[dict[str, str] | None, list[str]]:
    """Suggest an invalid UUID string when a <str:param> hits a model with a UUIDField PK."""
    if exc_type != 'ValidationError' or not path_converters:
        return None, []
    str_params = [
        c['name'] for c in path_converters if c.get('converter') == 'str' and c.get('name')
    ]
    if not str_params:
        return None, []

    uuid_pk_models: list[str] = []
    for label in sorted(model_labels):
        model = models_map.get(label)
        if not model:
            continue
        for field in model.get('fields', ()):
            if field.get('primary_key') and field.get('type') == 'UUIDField':
                uuid_pk_models.append(f"{label}.{field.get('name', 'pk')}")
    if not uuid_pk_models:
        return None, []

    suggested = {name: 'not-a-uuid' for name in str_params}
    evidence = [
        f"ValidationError with <str:{name}> path converter and UUIDField PK ({', '.join(uuid_pk_models)})."
        for name in str_params
    ]
    return suggested, evidence


def _collect_model_constraints(
    model_labels: list[str],
    models_map: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    constraints: list[dict[str, Any]] = []
    for label in sorted(model_labels):
        model = models_map.get(label)
        if not model:
            continue
        for field in model.get('fields', ()):
            if field.get('unique') and field.get('type') != 'AutoField' and field.get('name') != 'id':
                constraints.append(
                    {
                        'model': label,
                        'kind': 'unique_field',
                        'fields': [field['name']],
                        'source': model.get('source_file'),
                    }
                )
        for constraint in model.get('constraints', ()):
            constraints.append(
                {
                    'model': label,
                    'kind': constraint.get('type', 'Constraint'),
                    'name': constraint.get('name'),
                    'fields': list(constraint.get('fields', ())),
                    'source': model.get('source_file'),
                }
            )
    return constraints


def _discover_fixture_candidates(
    ep: dict[str, Any],
    analysis: dict[str, Any],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    testing = analysis.get('testing', {})
    referenced_models = set(ep.get('models_referenced', ()))

    seed_candidates = []
    for cmd in testing.get('seed_commands', ()):
        overlap = sorted(referenced_models & set(cmd.get('models_referenced', ())))
        if overlap:
            seed_candidates.append(
                {
                    'name': cmd['name'],
                    'source_file': cmd['source_file'],
                    'overlapping_models': overlap,
                    'has_atomic': cmd.get('has_atomic', False),
                    'constant_names': list(cmd.get('constant_names', ())),
                }
            )

    fixture_candidates = []
    for fx in testing.get('fixtures', ()):
        if fx.get('uses_api_client') or fx.get('uses_db'):
            fixture_candidates.append(
                {
                    'name': fx['name'],
                    'source_file': fx['source_file'],
                    'line': fx['line'],
                    'uses_db': fx.get('uses_db', False),
                    'uses_api_client': fx.get('uses_api_client', False),
                }
            )
    return seed_candidates, fixture_candidates


def build_draft_contract(
    incident: Any,
    *,
    analysis: dict[str, Any] | None = None,
    base_dir: str | None = None,
) -> dict[str, Any]:
    """Construct a structured, reviewable draft contract without reading registry.py."""
    normalized = validate_draft_incident_input(incident)
    app_analysis = analysis if analysis is not None else analyze_django_app(base_dir=base_dir)
    match_result, ep = _match_endpoint(normalized, app_analysis)

    if ep is None:
        return {
            'schema_version': DRAFT_SCHEMA_VERSION,
            'incident': normalized,
            'match': match_result,
            'endpoint': None,
            'failure_evidence': None,
            'reproduction_proposal': None,
            'regression_proposal': None,
            'needs_decision': [
                {
                    'field': 'endpoint_match',
                    'reason': match_result['reason'],
                    'options': [],
                }
            ],
            'source_references': [],
        }

    src_ref = _source_ref(ep)
    exc_type = normalized['exception_type']
    api_exceptions = app_analysis.get('api_exceptions', {})
    models_map = app_analysis.get('models', {})
    model_labels = list(ep.get('models_referenced', ()))
    constraints = _collect_model_constraints(model_labels, models_map)
    seed_candidates, fixture_candidates = _discover_fixture_candidates(ep, app_analysis)

    api_exc_info = api_exceptions.get(exc_type)
    is_drf_api_exc = api_exc_info is not None and match_result['exception_match'] in {
        'direct_api_exception',
        'known_api_exception_not_direct',
    }

    uses_atomic = bool(ep.get('transaction', {}).get('uses_atomic'))
    json_accesses = list(ep.get('json_field_accesses', ()))
    data_keys = list(ep.get('request', {}).get('data_keys', ()))
    query_keys = list(ep.get('request', {}).get('query_param_keys', ()))
    path_converters = list(ep.get('path_converters', ()))
    existing_tests = list(ep.get('existing_tests', ()))

    # Field-level reproduction proposal.
    if is_drf_api_exc:
        response_mode_field = _field_entry(
            'discovered',
            'drf_response',
            evidence=[f"APIException subclass '{exc_type}' raised in handler."],
            source=f"{api_exc_info['source_file']}:{api_exc_info['line']}",
        )
    else:
        response_mode_field = _field_entry(
            'inferred',
            'exception',
            evidence=[
                f"'{exc_type}' is not a discovered local DRF APIException subclass."
            ],
            source=src_ref,
            note='Confirm whether DRF catches this exception before Django middleware.',
        )

    tx_uses_field = _field_entry(
        'discovered',
        uses_atomic,
        evidence=(
            [f"transaction.atomic detected ({', '.join(ep['transaction']['kinds'])})."]
            if uses_atomic
            else ['No transaction.atomic detected directly inside handler AST.']
        ),
        source=src_ref,
        note='' if uses_atomic else 'Service-layer atomicity is not statically checked.',
    )

    if uses_atomic and exc_type == 'IntegrityError':
        tx_isolation_field = _field_entry(
            'inferred',
            True,
            evidence=[
                'Handler uses transaction.atomic and incident raised IntegrityError.'
            ],
            source=src_ref,
            note='pytest.mark.django_db(transaction=True) is typically required to verify DB rollback.',
        )
    else:
        tx_isolation_field = _field_entry(
            'discovered' if not uses_atomic else 'inferred',
            uses_atomic,
            evidence=['Derived from handler transaction.atomic usage.'],
            source=src_ref,
        )

    if seed_candidates:
        fixture_field = _field_entry(
            'inferred',
            {
                'seed_commands': [c['name'] for c in seed_candidates],
                'fixtures': [f['name'] for f in fixture_candidates],
            },
            evidence=[
                f"Seed command '{c['name']}' references {', '.join(c['overlapping_models'])}."
                for c in seed_candidates
            ],
            source=seed_candidates[0]['source_file'],
            note='Developer must select the exact row/state triggering this failure.',
        )
    elif fixture_candidates:
        fixture_field = _field_entry(
            'inferred',
            {
                'seed_commands': [],
                'fixtures': [f['name'] for f in fixture_candidates],
            },
            evidence=['Existing pytest fixtures discovered in test suite.'],
            source=fixture_candidates[0]['source_file'],
            note='No seed command matched referenced models; choose or author fixture state.',
        )
    else:
        fixture_field = _field_entry(
            'needs_decision',
            None,
            evidence=[],
            source=None,
            note='No matching fixture or seed command discovered.',
        )

    if data_keys:
        request_body_field = _field_entry(
            'needs_decision',
            {
                'discovered_keys': data_keys,
                'suggested_body': None,
            },
            evidence=[f"Handler reads request.data key(s): {', '.join(data_keys)}."],
            source=src_ref,
            note='Key names were discovered statically; concrete triggering values require approval.',
        )
    elif normalized['method'] in _WRITE_METHODS:
        request_body_field = _field_entry(
            'needs_decision',
            {
                'discovered_keys': [],
                'suggested_body': None,
            },
            evidence=['Write method endpoint reads no static request.data keys.'],
            source=src_ref,
            note='Confirm whether an empty JSON object {} or another payload is expected.',
        )
    else:
        request_body_field = _field_entry(
            'discovered',
            None,
            evidence=[f"Read-only HTTP method {normalized['method']}."],
            source=src_ref,
        )

    if query_keys:
        query_params_field = _field_entry(
            'needs_decision',
            {
                'discovered_keys': query_keys,
                'suggested_values': None,
            },
            evidence=[f"Handler reads query parameter(s): {', '.join(query_keys)}."],
            source=src_ref,
            note='Query parameter name(s) discovered; triggering value requires approval.',
        )
    else:
        query_params_field = _field_entry(
            'discovered',
            {},
            evidence=['No query parameter reads detected in handler AST.'],
            source=src_ref,
        )

    requires_login = bool(ep.get('view', {}).get('requires_login', False))
    suggested_path_kwargs, uuid_path_evidence = _suggest_invalid_uuid_path_kwargs(
        path_converters, model_labels, models_map, exc_type
    )
    if path_converters:
        if suggested_path_kwargs is not None:
            path_params_field = _field_entry(
                'inferred',
                {
                    'converters': path_converters,
                    'values': suggested_path_kwargs,
                },
                evidence=[
                    *(
                        f"Route defines path parameter '<{c['converter']}:{c['name']}>'."
                        for c in path_converters
                    ),
                    *uuid_path_evidence,
                ],
                source=src_ref,
                note=(
                    'Inferred invalid UUID string from <str:...> route + UUIDField PK + '
                    'ValidationError; confirm before approving.'
                ),
            )
        else:
            path_params_field = _field_entry(
                'needs_decision',
                {
                    'converters': path_converters,
                    'values': None,
                },
                evidence=[
                    f"Route defines path parameter '<{c['converter']}:{c['name']}>'."
                    for c in path_converters
                ],
                source=src_ref,
                note='Bind parameter values from the chosen fixture/seed record.',
            )
    else:
        path_params_field = _field_entry(
            'discovered',
            {},
            evidence=['Route has no path converters.'],
            source=src_ref,
        )

    pre_fix_status_field = (
        _field_entry(
            'discovered',
            api_exc_info['status_code'],
            evidence=[
                f"APIException '{exc_type}' declares status_code={api_exc_info['status_code']}."
            ],
            source=f"{api_exc_info['source_file']}:{api_exc_info['line']}",
        )
        if is_drf_api_exc and api_exc_info.get('status_code') is not None
        else _field_entry(
            'needs_decision',
            None,
            evidence=['Unhandled exceptions typically return HTTP 500 via Django.'],
            source=src_ref,
        )
    )

    # Structural invariants & regression proposal (never assuming buggy behavior is right).
    invariants: list[dict[str, Any]] = []
    if exc_type == 'IntegrityError' and uses_atomic:
        invariants.append(
            {
                'kind': 'atomic_rollback',
                'status': 'inferred',
                'summary': 'Verify no partial database writes persist on failure.',
                'evidence': [
                    'Handler wraps writes in transaction.atomic and incident raised IntegrityError.'
                ],
                'source': src_ref,
            }
        )
    for c in constraints:
        if c['kind'] in {'unique_field', 'UniqueConstraint'}:
            invariants.append(
                {
                    'kind': 'uniqueness_constraint',
                    'status': 'discovered',
                    'summary': (
                        f"Model {c['model']} enforces uniqueness on "
                        f"{', '.join(c['fields'])}."
                    ),
                    'evidence': [f"{c['kind']} on {c['model']}"],
                    'source': c['source'],
                }
            )
    if exc_type == 'KeyError' and json_accesses:
        for access in json_accesses:
            invariants.append(
                {
                    'kind': 'missing_json_key_guard',
                    'status': 'inferred',
                    'summary': (
                        f"Handler subscripts {access['target']}"
                        + ''.join(f'[{k!r}]' for k in access['path'])
                        + ' directly.'
                    ),
                    'evidence': [f"JSONField access at line {access['line']}"],
                    'source': (
                        f"{ep['view']['source_file']}:{access['line']}"
                        if ep['view'].get('source_file')
                        else None
                    ),
                }
            )
    if exc_type == 'ZeroDivisionError':
        invariants.append(
            {
                'kind': 'zero_denominator_case',
                'status': 'inferred',
                'summary': 'Exercise the endpoint with a zero-count/empty related collection.',
                'evidence': [f"Incident exception_type is '{exc_type}'."],
                'source': src_ref,
            }
        )

    needs_decision: list[dict[str, Any]] = [
        {
            'field': 'expected_status',
            'reason': (
                f"Confirm whether DRF status {api_exc_info['status_code']} should remain "
                'the intended post-fix HTTP status.'
                if is_drf_api_exc and api_exc_info.get('status_code') is not None
                else 'Expected post-fix HTTP status code cannot be safely inferred from code.'
            ),
            'options': (
                [api_exc_info['status_code']]
                if is_drf_api_exc and api_exc_info.get('status_code') is not None
                else [200, 400, 404, 409]
            ),
        },
        {
            'field': 'expected_response_body',
            'reason': 'Exact post-fix JSON response schema/values require developer approval.',
            'options': [],
        },
        {
            'field': 'fixture_selection',
            'reason': 'Select the specific fixture or seed record that triggers this incident.',
            'options': [c['name'] for c in seed_candidates]
            + [f['name'] for f in fixture_candidates],
        },
    ]

    if path_converters:
        needs_decision.append(
            {
                'field': 'path_parameter_values',
                'reason': 'Bind concrete path parameter value(s) from the approved fixture.',
                'options': [c['name'] for c in path_converters],
            }
        )

    if data_keys or normalized['method'] in _WRITE_METHODS:
        needs_decision.append(
            {
                'field': 'request_body',
                'reason': (
                    'Provide concrete triggering values for discovered request keys.'
                    if data_keys
                    else 'Confirm request body payload (e.g., empty object {}).'
                ),
                'options': data_keys,
            }
        )

    if query_keys:
        needs_decision.append(
            {
                'field': 'query_params',
                'reason': 'Provide concrete triggering query parameter value(s).',
                'options': query_keys,
            }
        )

    if exc_type == 'IntegrityError' and uses_atomic:
        needs_decision.append(
            {
                'field': 'rollback_policy',
                'reason': 'Confirm reject-whole-batch (e.g., HTTP 400/409) vs. skip/upsert duplicates.',
                'options': ['reject_whole_batch', 'skip_duplicates'],
            }
        )

    secret_leak_check = None
    if is_drf_api_exc and api_exc_info.get('has_secret_like_literal'):
        redacted_detail, _ = redact_secret_text(
            api_exc_info.get('default_detail_redacted') or ''
        )
        secret_leak_check = _field_entry(
            'inferred',
            {
                'forbidden_pattern_candidate': _GENERIC_CREDENTIAL_PATTERN,
                'redacted_detail_preview': redacted_detail,
            },
            evidence=[
                f"APIException '{exc_type}' contains a secret-like literal in default_detail (redacted)."
            ],
            source=f"{api_exc_info['source_file']}:{api_exc_info['line']}",
            note='Approve whether credentials should be stripped or replaced with [REDACTED].',
        )
        needs_decision.append(
            {
                'field': 'credential_redaction_policy',
                'reason': (
                    f"APIException '{exc_type}' exposes a secret-like literal; confirm "
                    'whether the fix strips it, replaces with [REDACTED], or changes the response contract.'
                ),
                'options': ['strip_credential', 'replace_with_redacted'],
            }
        )

    source_refs = sorted(
        {
            ref
            for ref in [
                src_ref,
                *(
                    [f"{api_exc_info['source_file']}:{api_exc_info['line']}"]
                    if api_exc_info
                    else []
                ),
                *(c['source_file'] for c in seed_candidates),
                *(c.get('source') for c in constraints),
            ]
            if ref
        }
    )

    return {
        'schema_version': DRAFT_SCHEMA_VERSION,
        'incident': normalized,
        'match': match_result,
        'endpoint': {
            'method': _field_entry('discovered', ep['method'], source=src_ref),
            'route': _field_entry('discovered', ep['route'], source=src_ref),
            'url_name': _field_entry('discovered', ep['url_name'], source=src_ref),
            'view_name': _field_entry('discovered', ep['view']['name'], source=src_ref),
            'source_file': _field_entry('discovered', ep['view'].get('source_file'), source=src_ref),
            'path_converters': _field_entry('discovered', path_converters, source=src_ref),
            'serializer_class': _field_entry(
                'discovered' if ep['view'].get('serializer_class') else 'needs_decision',
                ep['view'].get('serializer_class'),
                source=src_ref,
                note='' if ep['view'].get('serializer_class') else 'View defines no serializer_class.',
            ),
            'existing_tests': _field_entry(
                'discovered',
                existing_tests,
                evidence=['Tests calling reverse() on this URL name.'] if existing_tests else [],
            ),
            'requires_login': _field_entry(
                'discovered',
                requires_login,
                evidence=(
                    ['View is protected by @login_required or LoginRequiredMixin.']
                    if requires_login
                    else ['No @login_required decorator or LoginRequiredMixin detected.']
                ),
                source=src_ref,
            ),
        },
        'failure_evidence': {
            'exception_type': _field_entry(
                'discovered'
                if match_result['exception_match'] != 'not_statically_proven'
                else 'needs_decision',
                exc_type,
                evidence=[f"match={match_result['exception_match']}"],
                source=src_ref,
            ),
            'request_data_keys': _field_entry('discovered', data_keys, source=src_ref),
            'query_param_keys': _field_entry('discovered', query_keys, source=src_ref),
            'json_field_accesses': _field_entry('discovered', json_accesses, source=src_ref),
            'models_referenced': _field_entry('discovered', model_labels, source=src_ref),
            'model_constraints': _field_entry('discovered', constraints, source=src_ref),
            'transaction': _field_entry('discovered', ep.get('transaction', {}), source=src_ref),
            'orm_operations': _field_entry('discovered', ep.get('orm_operations', []), source=src_ref),
        },
        'reproduction_proposal': {
            'response_mode': response_mode_field,
            'pre_fix_status_code': pre_fix_status_field,
            'uses_transaction': tx_uses_field,
            'pytest_django_db_transaction': tx_isolation_field,
            'fixture_candidates': fixture_field,
            'path_params': path_params_field,
            'request_body': request_body_field,
            'query_params': query_params_field,
            'expected_original_exception': _field_entry(
                'discovered' if not is_drf_api_exc else 'discovered',
                exc_type,
                evidence=[f"Reported by incident metadata ({match_result['exception_match']})."],
                source=src_ref,
            ),
            'auth_mode': _field_entry(
                'inferred' if requires_login else 'discovered',
                'test_user' if requires_login else 'none',
                evidence=(
                    ['View requires login; suggest creating a temporary test user with force_login().']
                    if requires_login
                    else ['No login requirement detected on view.']
                ),
                source=src_ref,
            ),
        },
        'regression_proposal': {
            'structural_invariants': invariants,
            'expected_status': _field_entry(
                'needs_decision',
                api_exc_info['status_code']
                if is_drf_api_exc and api_exc_info.get('status_code') is not None
                else None,
                evidence=(
                    [f"DRF APIException '{exc_type}' declares {api_exc_info['status_code']}."]
                    if is_drf_api_exc and api_exc_info.get('status_code') is not None
                    else []
                ),
                source=src_ref,
                note='Developer approval required before generating regression assertions.',
            ),
            'expected_response_body': _field_entry(
                'needs_decision',
                None,
                note='Never auto-guessed from buggy implementation.',
            ),
            'rollback_check': (
                _field_entry(
                    'inferred',
                    True,
                    evidence=['IntegrityError raised inside transaction.atomic handler.'],
                    source=src_ref,
                    note='Confirm expected rollback/no-partial-write assertion.',
                )
                if exc_type == 'IntegrityError' and uses_atomic
                else _field_entry('discovered', False, source=src_ref)
            ),
            'credential_leak_check': secret_leak_check,
        },
        'needs_decision': needs_decision,
        'source_references': source_refs,
    }


def compare_draft_with_existing_contracts(
    draft: dict[str, Any],
    contracts: dict[tuple[str, str, str], Any] | None = None,
) -> dict[str, Any]:
    """Evaluation-only comparison against already-authored contracts.

    Called ONLY after draft construction; never feeds data back into drafts.
    """
    if contracts is None:
        raise ValueError(
            'contracts must be supplied explicitly to compare_draft_with_existing_contracts().'
        )

    incident = draft.get('incident') or {}
    key = (
        str(incident.get('method', '')).upper(),
        _normalize_route(str(incident.get('route', ''))),
        str(incident.get('exception_type', '')),
    )
    existing = contracts.get(key)
    if existing is None:
        return {
            'has_existing_contract': False,
            'contract_id': None,
            'fields': {},
            'summary': {},
            'gaps': ['No existing contract registered for this incident key.'],
        }

    if not draft.get('match', {}).get('matched'):
        return {
            'has_existing_contract': True,
            'contract_id': existing.contract_id,
            'fields': {},
            'summary': {'not_discovered': 1},
            'gaps': ['Draft failed to match the endpoint.'],
        }

    ep = draft['endpoint']
    repro = draft['reproduction_proposal']
    reg = draft['regression_proposal']
    fields: dict[str, str] = {}
    gaps: list[str] = []

    fields['url_name'] = (
        'discovered' if ep['url_name']['value'] == existing.url_name else 'not_discovered'
    )
    fields['request_method'] = (
        'discovered'
        if ep['method']['value'].lower() == existing.request_method
        else 'not_discovered'
    )
    fields['response_mode'] = (
        repro['response_mode']['status']
        if repro['response_mode']['value'] == existing.response_mode
        else 'not_discovered'
    )
    fields['uses_transaction'] = (
        repro['uses_transaction']['status']
        if repro['uses_transaction']['value'] == existing.uses_transaction
        else 'not_discovered'
    )

    # Honest evaluation of fixture selection: discovering seed_benchmark command
    # is NOT the same as selecting the exact fixture builder key.
    fields['fixture_key'] = 'unresolved'
    gaps.append(
        f"Exact fixture_key '{existing.fixture_key}' requires developer selection "
        '(seed/fixture candidates only were discovered).'
    )

    # Request body evaluation: keys vs concrete values.
    req_body = repro['request_body']['value']
    if existing.json_body is None:
        fields['json_body'] = 'discovered' if req_body is None else 'not_discovered'
    elif existing.json_body == {}:
        fields['json_body'] = 'unresolved'
        gaps.append('Empty JSON body {} requires confirmation for write endpoint.')
    else:
        existing_keys = set(existing.json_body.keys())
        discovered_keys = set(req_body.get('discovered_keys', ()) if isinstance(req_body, dict) else ())
        if existing_keys and existing_keys.issubset(discovered_keys):
            fields['json_body'] = 'inferred'
            gaps.append(
                f"Request key(s) {sorted(existing_keys)} discovered, but concrete values remain unresolved."
            )
        else:
            fields['json_body'] = 'not_discovered'
            gaps.append(f"Request body keys {sorted(existing_keys)} were not all discovered.")

    fields['expected_status'] = 'unresolved'
    gaps.append(f'Expected post-fix status {existing.expected_status} requires approval.')

    if existing.expected_json_template is not None:
        fields['expected_json_template'] = 'unresolved'
        gaps.append('Expected JSON response template requires developer approval.')

    if existing.verify_no_partial_db:
        fields['verify_no_partial_db'] = (
            'inferred' if reg['rollback_check']['value'] is True else 'not_discovered'
        )
        if existing.absent_skus or existing.preserved_sku:
            fields['rollback_row_targets'] = 'not_discovered'
            gaps.append(
                'Exact rollback assertion targets (absent/preserved SKUs) were not discovered.'
            )

    if existing.forbidden_response_patterns:
        leak_check = reg.get('credential_leak_check')
        if leak_check is not None:
            fields['forbidden_response_patterns'] = 'inferred'
            gaps.append(
                'Secret-like literal detected and redaction check proposed, but exact pattern policy needs approval.'
            )
        else:
            fields['forbidden_response_patterns'] = 'not_discovered'
            gaps.append('Forbidden response pattern was not discovered.')

    counts: dict[str, int] = {}
    for state in fields.values():
        counts[state] = counts.get(state, 0) + 1

    return {
        'has_existing_contract': True,
        'contract_id': existing.contract_id,
        'fields': dict(sorted(fields.items())),
        'summary': dict(sorted(counts.items())),
        'gaps': gaps,
    }


def format_draft_summary(draft: dict[str, Any]) -> str:
    """Format a concise human-readable summary of a draft contract report."""
    inc = draft['incident']
    match = draft['match']
    lines = [
        f"BFL Draft Contract Report (schema {draft['schema_version']})",
        (
            f"Incident: id={inc['id']} | {inc['method']} /{inc['route']} | "
            f"exception={inc['exception_type']}"
        ),
        (
            f"Match: {match['status']} "
            f"(exception_match={match['exception_match']}) - {match['reason']}"
        ),
    ]
    if draft.get('endpoint'):
        ep = draft['endpoint']
        repro = draft['reproduction_proposal']
        lines.extend(
            [
                f"View: {ep['view_name']['value']} ({ep['source_file']['value'] or 'unknown'}) "
                f"| url_name={ep['url_name']['value']}",
                (
                    f"Response mode: {repro['response_mode']['value']} "
                    f"[{repro['response_mode']['status']}] | "
                    f"uses_atomic={repro['uses_transaction']['value']} "
                    f"[{repro['uses_transaction']['status']}]"
                ),
            ]
        )
    if draft.get('needs_decision'):
        lines.append('')
        lines.append('Decisions required before generating executable tests:')
        for item in draft['needs_decision']:
            opts = f" (options: {', '.join(map(str, item['options']))})" if item['options'] else ''
            lines.append(f"  - {item['field']}: {item['reason']}{opts}")
    evaluation = draft.get('evaluation')
    if evaluation:
        lines.append('')
        lines.append(
            f"Evaluation vs existing contract '{evaluation['contract_id']}':"
        )
        for field, state in evaluation['fields'].items():
            lines.append(f"  - {field}: {state}")
    return '\n'.join(lines)
