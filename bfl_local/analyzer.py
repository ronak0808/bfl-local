"""Deterministic, read-only static analyzer for Django/DRF applications.

Combines safe Django runtime metadata (URL resolver, app registry, settings)
with static Python AST inspection of view, model, test, and seed-command files.
Never executes views, tests, fixtures, or generated code, makes zero network
requests, performs no database writes, and redacts secret-like literals.
"""

from __future__ import annotations

import ast
import configparser
from pathlib import Path
import re
import sys
from typing import Any

from django.apps import apps
from django.conf import settings
from django.urls import URLPattern, URLResolver, get_resolver

SCHEMA_VERSION = '1.0'

_EXCLUDED_DIR_NAMES = frozenset(
    {
        '.git',
        '.hg',
        '.svn',
        '.venv',
        'venv',
        'env',
        '__pycache__',
        '.pytest_cache',
        'node_modules',
        'migrations',
        'generated_tests',
    }
)
_IGNORED_HTTP_METHODS = frozenset({'options', 'head', 'trace'})
_HANDLER_HTTP_METHODS = frozenset({'get', 'post', 'put', 'patch', 'delete'})
_PATH_CONVERTER_RE = re.compile(
    r'<(?:(?P<converter>[a-zA-Z_][a-zA-Z0-9_]*):)?(?P<name>[a-zA-Z_][a-zA-Z0-9_]*)>'
)
_REGEX_GROUP_RE = re.compile(r'\(\?P<(?P<name>[a-zA-Z_][a-zA-Z0-9_]*)>[^)]+\)')

_SECRET_KV_RE = re.compile(
    r'(?i)\b(?P<key>api[_-]?key|access[_-]?key|client[_-]?secret|private[_-]?key|'
    r'secret|token|password|passwd|auth(?:orization)?)\s*(?P<sep>[:=])\s*'
    r'(?P<val>Bearer\s+\S+|"[^"]*"|\'[^\']*\'|[^\s,;\)\]\}\>]+)'
)
_BEARER_RE = re.compile(r'(?i)\bBearer\s+[A-Za-z0-9._\-+/=]+')
_PREFIX_SECRET_RE = re.compile(
    r'\b(?:sk_live|sk_test|pk_live|bfl_pk|AIza|ghp|AKIA)[A-Za-z0-9_\-]{6,}\b'
)
_ATOMIC_NAMES = frozenset({'atomic'})
_ORM_QUERY_METHODS = frozenset(
    {
        'all',
        'bulk_create',
        'bulk_update',
        'create',
        'delete',
        'exists',
        'filter',
        'first',
        'get',
        'get_or_create',
        'last',
        'prefetch_related',
        'select_related',
        'update',
        'update_or_create',
        'values',
        'values_list',
    }
)
_SHORTCUT_ORM_CALLS = frozenset({'get_object_or_404', 'get_list_or_404'})
_DRF_API_EXCEPTION_BASES = frozenset(
    {
        'APIException',
        'ValidationError',
        'ParseError',
        'AuthenticationFailed',
        'NotAuthenticated',
        'PermissionDenied',
        'NotFound',
        'MethodNotAllowed',
        'NotAcceptable',
        'UnsupportedMediaType',
        'Throttled',
    }
)


def redact_secret_text(value: str, max_length: int = 240) -> tuple[str, bool]:
    """Redact common credential patterns from text without returning raw secrets."""
    if not isinstance(value, str):
        return '', False
    had_secret = False

    def _replace_kv(match: re.Match[str]) -> str:
        nonlocal had_secret
        raw_val = match.group('val')
        cleaned = raw_val.strip('\'"')
        if cleaned.upper() == '[REDACTED]':
            return match.group(0)
        had_secret = True
        return f"{match.group('key')}{match.group('sep')}[REDACTED]"

    text = _SECRET_KV_RE.sub(_replace_kv, value)
    if _BEARER_RE.search(text):
        had_secret = True
        text = _BEARER_RE.sub('Bearer [REDACTED]', text)
    if _PREFIX_SECRET_RE.search(text):
        had_secret = True
        text = _PREFIX_SECRET_RE.sub('[REDACTED]', text)
    if len(text) > max_length:
        text = text[: max_length - 3] + '...'
    return text, had_secret


def _contains_secret_like_literal(value: str) -> bool:
    _, had_secret = redact_secret_text(value)
    return had_secret


def _resolve_base_dir(base_dir: str | Path | None = None) -> Path:
    if base_dir is not None:
        return Path(base_dir).resolve()
    configured = getattr(settings, 'BASE_DIR', None)
    if configured is not None:
        return Path(configured).resolve()
    return Path.cwd().resolve()


def _relpath_str(path: Path | None, base_dir: Path) -> str | None:
    if path is None:
        return None
    try:
        resolved = path.resolve()
        return resolved.relative_to(base_dir).as_posix()
    except ValueError:
        return None


def _parse_python_file(
    path: Path,
    base_dir: Path,
    findings: list[dict[str, Any]],
) -> ast.Module | None:
    rel = _relpath_str(path, base_dir) or path.name
    if not path.is_file():
        findings.append(
            {
                'kind': 'missing_source',
                'severity': 'warning',
                'source_file': rel,
                'line': None,
                'summary': 'Source file was not found on disk during static analysis.',
                'confidence': 'high',
            }
        )
        return None
    try:
        source = path.read_text(encoding='utf-8')
        return ast.parse(source, filename=rel)
    except (OSError, UnicodeDecodeError, SyntaxError) as exc:
        findings.append(
            {
                'kind': 'parse_error',
                'severity': 'warning',
                'source_file': rel,
                'line': getattr(exc, 'lineno', None),
                'summary': f'Unable to parse Python source ({type(exc).__name__}).',
                'confidence': 'high',
            }
        )
        return None


def _parse_path_converters(route: str) -> list[dict[str, str]]:
    converters: list[dict[str, str]] = []
    for match in _PATH_CONVERTER_RE.finditer(route):
        converters.append(
            {
                'name': match.group('name'),
                'converter': match.group('converter') or 'str',
            }
        )
    if not converters:
        for match in _REGEX_GROUP_RE.finditer(route):
            converters.append({'name': match.group('name'), 'converter': 'regex'})
    return converters


def _get_module_file(module_name: str | None) -> Path | None:
    if not module_name:
        return None
    mod = sys.modules.get(module_name)
    raw_file = getattr(mod, '__file__', None) if mod is not None else None
    if not raw_file or not isinstance(raw_file, str):
        return None
    return Path(raw_file)


def _attr_chain(node: ast.AST) -> str | None:
    parts: list[str] = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        return '.'.join(reversed(parts))
    return None


def _is_atomic_call_or_ref(node: ast.AST) -> bool:
    if isinstance(node, ast.Call):
        return _is_atomic_call_or_ref(node.func)
    if isinstance(node, ast.Attribute):
        return node.attr in _ATOMIC_NAMES
    if isinstance(node, ast.Name):
        return node.id in _ATOMIC_NAMES
    return False


def _is_method_decorator_atomic(decorator: ast.AST) -> bool:
    if _is_atomic_call_or_ref(decorator):
        return True
    if isinstance(decorator, ast.Call):
        func_chain = _attr_chain(decorator.func)
        if func_chain and func_chain.endswith('method_decorator'):
            return any(_is_atomic_call_or_ref(arg) for arg in decorator.args)
    return False


def _extract_constant_str(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _extract_constant_int(node: ast.AST) -> int | None:
    if (
        isinstance(node, ast.Constant)
        and isinstance(node.value, int)
        and not isinstance(node.value, bool)
    ):
        return node.value
    return None


def _unwrap_subscript_chain(node: ast.Subscript) -> tuple[ast.AST, list[str], bool]:
    keys: list[str] = []
    has_dynamic = False
    cur: ast.AST = node
    while isinstance(cur, ast.Subscript):
        key = _extract_constant_str(cur.slice)
        if key is not None:
            keys.append(key)
        else:
            has_dynamic = True
            keys.append('<dynamic>')
        cur = cur.value
    keys.reverse()
    return cur, keys, has_dynamic


def _discover_models(base_dir: Path) -> tuple[dict[str, dict[str, Any]], set[str], dict[str, set[str]], set[str]]:
    """Inspect installed Django models without touching the database."""
    models_map: dict[str, dict[str, Any]] = {}
    local_app_labels: set[str] = set()
    model_name_to_labels: dict[str, set[str]] = {}
    json_field_names: set[str] = set()

    for app_config in sorted(apps.get_app_configs(), key=lambda a: a.label):
        app_path = Path(app_config.path).resolve() if app_config.path else None
        rel_app = _relpath_str(app_path, base_dir)
        is_local = rel_app is not None and not any(
            part in _EXCLUDED_DIR_NAMES for part in Path(rel_app).parts
        )
        if not is_local:
            continue
        local_app_labels.add(app_config.label)
        for model in sorted(app_config.get_models(), key=lambda m: m._meta.label):
            meta = model._meta
            fields_info: list[dict[str, Any]] = []
            for field in meta.get_fields():
                if getattr(field, 'auto_created', False) and not getattr(
                    field, 'concrete', False
                ):
                    continue
                field_type = type(field).__name__
                if field_type == 'JSONField':
                    json_field_names.add(field.name)
                validators = sorted(
                    {type(v).__name__ for v in getattr(field, 'validators', ())}
                )
                related_model = None
                on_delete = None
                if getattr(field, 'is_relation', False) and getattr(
                    field, 'related_model', None
                ):
                    related_model = field.related_model._meta.label
                    remote = getattr(field, 'remote_field', None)
                    raw_on_delete = getattr(remote, 'on_delete', None)
                    if callable(raw_on_delete):
                        on_delete = getattr(raw_on_delete, '__name__', 'unknown')
                max_length = getattr(field, 'max_length', None)
                fields_info.append(
                    {
                        'name': field.name,
                        'type': field_type,
                        'primary_key': bool(getattr(field, 'primary_key', False)),
                        'null': bool(getattr(field, 'null', False)),
                        'blank': bool(getattr(field, 'blank', False)),
                        'unique': bool(getattr(field, 'unique', False)),
                        'max_length': max_length if isinstance(max_length, int) else None,
                        'has_default': bool(
                            getattr(field, 'has_default', lambda: False)()
                        ),
                        'validators': validators,
                        'related_model': related_model,
                        'on_delete': on_delete,
                    }
                )
            constraints_info = []
            for constraint in meta.constraints:
                constraints_info.append(
                    {
                        'name': getattr(constraint, 'name', 'unnamed'),
                        'type': type(constraint).__name__,
                        'fields': list(getattr(constraint, 'fields', ())),
                    }
                )
            constraints_info.sort(key=lambda c: (c['type'], c['name']))
            src_file = _relpath_str(_get_module_file(model.__module__), base_dir)
            models_map[meta.label] = {
                'app_label': meta.app_label,
                'name': model.__name__,
                'db_table': meta.db_table,
                'fields': fields_info,
                'constraints': constraints_info,
                'source_file': src_file,
            }
            model_name_to_labels.setdefault(model.__name__, set()).add(meta.label)

    return models_map, local_app_labels, model_name_to_labels, json_field_names


def _discover_api_exceptions(
    base_dir: Path,
    ast_cache: dict[Path, ast.Module | None],
    findings: list[dict[str, Any]],
) -> dict[str, dict[str, Any]]:
    """Find DRF APIException subclasses and statically declared status codes."""
    exceptions: dict[str, dict[str, Any]] = {}
    for py_file in _iter_local_python_files(base_dir):
        tree = _get_cached_ast(py_file, base_dir, ast_cache, findings)
        if tree is None:
            continue
        rel = _relpath_str(py_file, base_dir) or py_file.name
        for node in tree.body:
            if not isinstance(node, ast.ClassDef):
                continue
            base_names = [_attr_chain(b) or '' for b in node.bases]
            simple_bases = [b.rsplit('.', 1)[-1] for b in base_names if b]
            if not any(b in _DRF_API_EXCEPTION_BASES for b in simple_bases):
                continue
            status_code = None
            default_code = None
            default_detail_redacted = None
            has_secret = False
            for stmt in node.body:
                if isinstance(stmt, ast.Assign):
                    for target in stmt.targets:
                        if not isinstance(target, ast.Name):
                            continue
                        if target.id == 'status_code':
                            status_code = _extract_constant_int(stmt.value)
                        elif target.id == 'default_code':
                            default_code = _extract_constant_str(stmt.value)
                        elif target.id == 'default_detail':
                            raw_detail = _extract_constant_str(stmt.value)
                            if raw_detail is not None:
                                default_detail_redacted, has_secret = redact_secret_text(
                                    raw_detail
                                )
            exceptions[node.name] = {
                'source_file': rel,
                'line': node.lineno,
                'base_classes': simple_bases,
                'status_code': status_code,
                'default_code': default_code,
                'has_secret_like_literal': has_secret,
                'default_detail_redacted': default_detail_redacted,
            }
            if has_secret:
                findings.append(
                    {
                        'kind': 'secret_like_literal',
                        'severity': 'warning',
                        'source_file': rel,
                        'line': node.lineno,
                        'summary': (
                            f"APIException subclass '{node.name}' defines a secret-like "
                            'literal in default_detail (value redacted).'
                        ),
                        'confidence': 'high',
                    }
                )
    return dict(sorted(exceptions.items()))


def _iter_local_python_files(base_dir: Path) -> list[Path]:
    files: list[Path] = []
    for path in base_dir.rglob('*.py'):
        try:
            rel_parts = path.relative_to(base_dir).parts
        except ValueError:
            continue
        if any(part in _EXCLUDED_DIR_NAMES for part in rel_parts):
            continue
        files.append(path)
    files.sort()
    return files


def _get_cached_ast(
    path: Path,
    base_dir: Path,
    ast_cache: dict[Path, ast.Module | None],
    findings: list[dict[str, Any]],
) -> ast.Module | None:
    resolved = path.resolve()
    if resolved not in ast_cache:
        ast_cache[resolved] = _parse_python_file(resolved, base_dir, findings)
    return ast_cache[resolved]


def _extract_method_literals(node: ast.AST) -> set[str] | None:
    if not isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return None
    methods: set[str] = set()
    for elt in node.elts:
        if not isinstance(elt, ast.Constant) or not isinstance(elt.value, str):
            return None
        lowered = elt.value.strip().lower()
        if not lowered:
            return None
        if lowered not in _IGNORED_HTTP_METHODS:
            methods.add(lowered.upper())
    return methods


def _decorator_target_name(decorator: ast.AST) -> str | None:
    target = decorator.func if isinstance(decorator, ast.Call) else decorator
    if isinstance(target, ast.Name):
        return target.id
    if isinstance(target, ast.Attribute):
        return target.attr
    return None


def _resolve_function_methods(
    func_node: ast.FunctionDef | ast.AsyncFunctionDef | None,
    callback: Any,
) -> list[str]:
    if not callable(callback) or func_node is None:
        return ['UNKNOWN']

    restricted: set[str] | None = None
    for decorator in func_node.decorator_list:
        name = _decorator_target_name(decorator)
        allowed: set[str] | None = None
        if name in {'require_GET', 'require_safe'}:
            allowed = {'GET'}
        elif name == 'require_POST':
            allowed = {'POST'}
        elif name == 'require_http_methods':
            if not isinstance(decorator, ast.Call) or len(decorator.args) != 1:
                return ['UNKNOWN']
            parsed = _extract_method_literals(decorator.args[0])
            if not parsed:
                return ['UNKNOWN']
            allowed = parsed
        elif name == 'api_view':
            if not isinstance(decorator, ast.Call) or len(decorator.args) == 0:
                allowed = {'GET'}
            elif len(decorator.args) == 1:
                parsed = _extract_method_literals(decorator.args[0])
                if not parsed:
                    return ['UNKNOWN']
                allowed = parsed
            else:
                return ['UNKNOWN']

        if allowed is not None:
            restricted = allowed if restricted is None else (restricted & allowed)
            if not restricted:
                return ['UNKNOWN']

    if restricted is not None:
        return sorted(restricted)
    return ['GET']


def _view_requires_login(
    func_node: ast.FunctionDef | ast.AsyncFunctionDef | None,
    base_classes: list[str],
) -> bool:
    if 'LoginRequiredMixin' in base_classes:
        return True
    if func_node is None:
        return False
    for decorator in func_node.decorator_list:
        if _decorator_target_name(decorator) == 'login_required':
            return True
    return False


def _resolve_drf_methods(view_class: type | None, view_func: Any) -> list[str]:
    if view_class is None:
        return ['UNKNOWN']
    explicit: list[str] = []
    for method in sorted(_HANDLER_HTTP_METHODS):
        if method in view_class.__dict__:
            explicit.append(method.upper())
    if explicit:
        return explicit

    mro_names = {cls.__name__ for cls in view_class.__mro__}
    inferred: set[str] = set()
    if 'ListAPIView' in mro_names or 'RetrieveAPIView' in mro_names:
        inferred.add('GET')
    if 'CreateAPIView' in mro_names:
        inferred.add('POST')
    if 'UpdateAPIView' in mro_names:
        inferred.update({'PUT', 'PATCH'})
    if 'DestroyAPIView' in mro_names:
        inferred.add('DELETE')
    if 'ListCreateAPIView' in mro_names:
        inferred.update({'GET', 'POST'})
    if 'RetrieveUpdateAPIView' in mro_names:
        inferred.update({'GET', 'PUT', 'PATCH'})
    if 'RetrieveDestroyAPIView' in mro_names:
        inferred.update({'GET', 'DELETE'})
    if 'RetrieveUpdateDestroyAPIView' in mro_names:
        inferred.update({'GET', 'PUT', 'PATCH', 'DELETE'})
    if inferred:
        return sorted(inferred)

    allowed = getattr(view_class, 'http_method_names', ())
    fallback = [
        m.upper()
        for m in allowed
        if isinstance(m, str)
        and m.lower() not in _IGNORED_HTTP_METHODS
        and callable(getattr(view_class, m.lower(), None))
    ]
    return sorted(set(fallback)) or ['UNKNOWN']


def _safe_class_setting_names(value: Any) -> list[str] | str:
    if value is None:
        return 'inherited'
    if isinstance(value, (list, tuple)):
        names = []
        for item in value:
            if isinstance(item, type):
                names.append(f'{item.__module__}.{item.__qualname__}')
            elif isinstance(item, str):
                names.append(item)
            else:
                names.append(type(item).__name__)
        return names
    return 'unknown'


def _extract_class_node(tree: ast.Module | None, class_name: str) -> ast.ClassDef | None:
    if tree is None:
        return None
    for node in tree.body:
        if isinstance(node, ast.ClassDef) and node.name == class_name:
            return node
    return None


def _extract_function_node(
    scope: ast.Module | ast.ClassDef | None,
    func_name: str,
) -> ast.FunctionDef | ast.AsyncFunctionDef | None:
    if scope is None:
        return None
    for node in scope.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == func_name:
            return node
    return None


def _analyze_handler_ast(
    nodes: list[ast.AST],
    source_file: str | None,
    model_name_to_labels: dict[str, set[str]],
    json_field_names: set[str],
    api_exceptions: dict[str, dict[str, Any]],
    findings: list[dict[str, Any]],
) -> dict[str, Any]:
    data_keys: set[str] = set()
    query_param_keys: set[str] = set()
    has_dynamic_request = False
    models_referenced: set[str] = set()
    orm_operations: set[str] = set()
    json_field_accesses: list[dict[str, Any]] = []
    seen_json_access: set[tuple[str, tuple[str, ...], int]] = set()
    atomic_kinds: set[str] = set()
    atomic_lines: set[int] = set()
    exceptions_raised: set[str] = set()
    uncertainties: set[str] = set()

    for root in nodes:
        if isinstance(root, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for dec in root.decorator_list:
                if _is_method_decorator_atomic(dec):
                    atomic_kinds.add('decorator')
                    atomic_lines.add(getattr(dec, 'lineno', root.lineno))

        for node in ast.walk(root):
            if isinstance(node, ast.With):
                for item in node.items:
                    if _is_atomic_call_or_ref(item.context_expr):
                        atomic_kinds.add('context_manager')
                        atomic_lines.add(node.lineno)
            elif isinstance(node, ast.AsyncWith):
                for item in node.items:
                    if _is_atomic_call_or_ref(item.context_expr):
                        atomic_kinds.add('context_manager')
                        atomic_lines.add(node.lineno)
            elif isinstance(node, ast.Raise) and node.exc is not None:
                exc_name = None
                if isinstance(node.exc, ast.Call):
                    chain = _attr_chain(node.exc.func)
                    exc_name = chain.rsplit('.', 1)[-1] if chain else None
                elif isinstance(node.exc, ast.Name):
                    exc_name = node.exc.id
                elif isinstance(node.exc, ast.Attribute):
                    exc_name = node.exc.attr
                if exc_name:
                    exceptions_raised.add(exc_name)
                else:
                    uncertainties.add('dynamic_raise_statement')
            elif isinstance(node, ast.Call):
                chain = _attr_chain(node.func)
                if not chain:
                    continue
                if chain.endswith('request.data.get') or chain == 'request.data.get':
                    key = _extract_constant_str(node.args[0]) if node.args else None
                    if key is not None:
                        data_keys.add(key)
                    else:
                        has_dynamic_request = True
                elif (
                    chain.endswith('request.query_params.get')
                    or chain == 'request.query_params.get'
                    or chain.endswith('request.GET.get')
                ):
                    key = _extract_constant_str(node.args[0]) if node.args else None
                    if key is not None:
                        query_param_keys.add(key)
                    else:
                        has_dynamic_request = True
                else:
                    parts = chain.split('.')
                    if len(parts) >= 3 and parts[1] == 'objects' and parts[2] in _ORM_QUERY_METHODS:
                        model_name = parts[0]
                        if model_name in model_name_to_labels:
                            models_referenced.update(model_name_to_labels[model_name])
                            orm_operations.add(f'{model_name}.objects.{parts[2]}')
                    elif parts[-1] in _SHORTCUT_ORM_CALLS and node.args:
                        arg_chain = _attr_chain(node.args[0])
                        if arg_chain:
                            model_name = arg_chain.split('.')[0]
                            if model_name in model_name_to_labels:
                                models_referenced.update(model_name_to_labels[model_name])
                                orm_operations.add(f'{model_name}.{parts[-1]}')
            elif isinstance(node, ast.Subscript):
                base, keys, has_dyn = _unwrap_subscript_chain(node)
                base_chain = _attr_chain(base)
                if not base_chain:
                    continue
                if base_chain.endswith('request.data'):
                    if keys and keys[0] != '<dynamic>':
                        data_keys.add(keys[0])
                    if has_dyn:
                        has_dynamic_request = True
                elif base_chain.endswith('request.query_params') or base_chain.endswith('request.GET'):
                    if keys and keys[0] != '<dynamic>':
                        query_param_keys.add(keys[0])
                    if has_dyn:
                        has_dynamic_request = True
                else:
                    last_attr = base_chain.rsplit('.', 1)[-1]
                    if last_attr in json_field_names:
                        dedupe_key = (base_chain, tuple(keys), node.lineno)
                        if dedupe_key not in seen_json_access:
                            seen_json_access.add(dedupe_key)
                            json_field_accesses.append(
                                {
                                    'target': base_chain,
                                    'path': keys,
                                    'line': node.lineno,
                                }
                            )
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                if _contains_secret_like_literal(node.value):
                    findings.append(
                        {
                            'kind': 'secret_like_literal',
                            'severity': 'warning',
                            'source_file': source_file,
                            'line': node.lineno,
                            'summary': 'Handler contains a secret-like string literal (value redacted).',
                            'confidence': 'medium',
                        }
                    )

    if has_dynamic_request:
        uncertainties.add('dynamic_request_access')

    # Keep only the deepest access per (target, line) to avoid duplicate prefix entries.
    json_field_accesses.sort(key=lambda item: (item['line'], item['target'], -len(item['path'])))
    filtered_json: list[dict[str, Any]] = []
    for item in json_field_accesses:
        if any(
            existing['line'] == item['line']
            and existing['target'] == item['target']
            and len(existing['path']) > len(item['path'])
            and existing['path'][: len(item['path'])] == item['path']
            for existing in filtered_json
        ):
            continue
        filtered_json.append(item)

    matched_api_exceptions = [
        name for name in sorted(exceptions_raised) if name in api_exceptions
    ]
    if matched_api_exceptions:
        statuses = sorted(
            {
                api_exceptions[name]['status_code']
                for name in matched_api_exceptions
                if api_exceptions[name]['status_code'] is not None
            }
        )
        exception_classification = {
            'response_mode': 'drf_response',
            'status_codes': statuses,
            'confidence': 'high' if statuses else 'medium',
            'reason': (
                'Handler directly raises DRF APIException subclass(es): '
                + ', '.join(matched_api_exceptions)
            ),
        }
    elif exceptions_raised:
        exception_classification = {
            'response_mode': 'exception',
            'status_codes': [],
            'confidence': 'medium',
            'reason': (
                'Handler raises non-APIException symbol(s): '
                + ', '.join(sorted(exceptions_raised))
            ),
        }
    else:
        exception_classification = {
            'response_mode': 'unknown',
            'status_codes': [],
            'confidence': 'low',
            'reason': 'No explicit raise statement found in handler body; unhandled runtime exceptions are not statically proven.',
        }

    return {
        'data_keys': sorted(data_keys),
        'query_param_keys': sorted(query_param_keys),
        'has_dynamic_request_access': has_dynamic_request,
        'models_referenced': sorted(models_referenced),
        'orm_operations': sorted(orm_operations),
        'json_field_accesses': filtered_json,
        'transaction': {
            'uses_atomic': bool(atomic_kinds),
            'kinds': sorted(atomic_kinds),
            'lines': sorted(atomic_lines),
        },
        'exceptions_raised': sorted(exceptions_raised),
        'exception_classification': exception_classification,
        'uncertainties': sorted(uncertainties),
    }


def _collect_url_patterns(
    patterns: list[Any],
    prefix: str = '',
    include_admin: bool = False,
) -> list[tuple[str, URLPattern]]:
    collected: list[tuple[str, URLPattern]] = []
    for entry in patterns:
        if isinstance(entry, URLResolver):
            if not include_admin and entry.namespace == 'admin':
                continue
            nested_prefix = f'{prefix}{entry.pattern}'
            collected.extend(
                _collect_url_patterns(
                    entry.url_patterns,
                    prefix=nested_prefix,
                    include_admin=include_admin,
                )
            )
        elif isinstance(entry, URLPattern):
            full_route = f'{prefix}{entry.pattern}'.lstrip('/')
            collected.append((full_route, entry))
    return collected


def _discover_endpoints(
    base_dir: Path,
    url_patterns: list[Any] | None,
    include_admin: bool,
    model_name_to_labels: dict[str, set[str]],
    json_field_names: set[str],
    api_exceptions: dict[str, dict[str, Any]],
    url_name_references: dict[str, list[str]],
    ast_cache: dict[Path, ast.Module | None],
    findings: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    patterns = url_patterns if url_patterns is not None else get_resolver().url_patterns
    endpoints: list[dict[str, Any]] = []
    for route, entry in _collect_url_patterns(patterns, include_admin=include_admin):
        callback = entry.callback
        view_class = getattr(callback, 'view_class', None) or getattr(callback, 'cls', None)
        is_cbv = isinstance(view_class, type)
        view_name = view_class.__name__ if is_cbv else getattr(callback, '__name__', 'unknown')
        view_qualname = (
            view_class.__qualname__ if is_cbv else getattr(callback, '__qualname__', view_name)
        )
        view_module = view_class.__module__ if is_cbv else getattr(callback, '__module__', '')
        src_path = _get_module_file(view_module)
        rel_src = _relpath_str(src_path, base_dir)
        tree = (
            _get_cached_ast(src_path, base_dir, ast_cache, findings)
            if src_path is not None and rel_src is not None
            else None
        )

        class_node = _extract_class_node(tree, view_name) if is_cbv else None
        serializer_class = None
        if is_cbv:
            raw_ser = getattr(view_class, 'serializer_class', None)
            if isinstance(raw_ser, type):
                serializer_class = raw_ser.__name__
            perm_classes = _safe_class_setting_names(
                view_class.__dict__.get('permission_classes')
            )
            auth_classes = _safe_class_setting_names(
                view_class.__dict__.get('authentication_classes')
            )
            base_classes = [b.__name__ for b in view_class.__bases__]
            methods = _resolve_drf_methods(view_class, callback)
            view_line = class_node.lineno if class_node is not None else None
            view_kind = 'cbv'
            requires_login = _view_requires_login(None, base_classes)
        else:
            perm_classes = 'unknown'
            auth_classes = 'unknown'
            base_classes = []
            func_node = _extract_function_node(tree, view_name)
            methods = _resolve_function_methods(func_node, callback)
            view_line = func_node.lineno if func_node is not None else None
            view_kind = 'function' if callable(callback) else 'unknown'
            requires_login = _view_requires_login(func_node, base_classes)

        for method in methods:
            handler_nodes: list[ast.AST] = []
            if is_cbv and class_node is not None:
                method_node = _extract_function_node(class_node, method.lower())
                if method_node is not None:
                    handler_nodes.append(method_node)
                for helper_name in ('get_queryset', 'get_object', 'get_serializer_class'):
                    helper_node = _extract_function_node(class_node, helper_name)
                    if helper_node is not None:
                        handler_nodes.append(helper_node)
            elif not is_cbv and tree is not None:
                func_node = _extract_function_node(tree, view_name)
                if func_node is not None:
                    handler_nodes.append(func_node)

            ast_info = _analyze_handler_ast(
                handler_nodes,
                rel_src,
                model_name_to_labels,
                json_field_names,
                api_exceptions,
                findings,
            )
            uncertainties = set(ast_info['uncertainties'])
            if serializer_class is None and is_cbv:
                uncertainties.add('no_serializer_class')
            if rel_src is None:
                uncertainties.add('external_or_missing_source')
            if not handler_nodes and rel_src is not None:
                uncertainties.add('handler_method_not_found_in_ast')
            if not ast_info['models_referenced']:
                # Check runtime queryset model if declared on generic CBV.
                queryset = getattr(view_class, 'queryset', None) if is_cbv else None
                qs_model = getattr(queryset, 'model', None)
                if qs_model is not None and hasattr(qs_model, '_meta'):
                    ast_info['models_referenced'].append(qs_model._meta.label)
                elif serializer_class is not None and is_cbv:
                    ser_meta = getattr(getattr(view_class, 'serializer_class', None), 'Meta', None)
                    ser_model = getattr(ser_meta, 'model', None)
                    if ser_model is not None and hasattr(ser_model, '_meta'):
                        ast_info['models_referenced'].append(ser_model._meta.label)

            confidence = 'high' if (rel_src and handler_nodes and not ast_info['has_dynamic_request_access']) else (
                'medium' if rel_src else 'low'
            )
            endpoints.append(
                {
                    'route': route,
                    'url_name': entry.name,
                    'method': method,
                    'path_converters': _parse_path_converters(route),
                    'view': {
                        'name': view_name,
                        'qualname': view_qualname,
                        'module': view_module,
                        'source_file': rel_src,
                        'line': view_line,
                        'kind': view_kind,
                        'base_classes': base_classes,
                        'serializer_class': serializer_class,
                        'permission_classes': perm_classes,
                        'authentication_classes': auth_classes,
                        'requires_login': requires_login,
                    },
                    'request': {
                        'data_keys': ast_info['data_keys'],
                        'query_param_keys': ast_info['query_param_keys'],
                        'has_dynamic_request_access': ast_info['has_dynamic_request_access'],
                    },
                    'models_referenced': sorted(set(ast_info['models_referenced'])),
                    'orm_operations': ast_info['orm_operations'],
                    'json_field_accesses': ast_info['json_field_accesses'],
                    'transaction': ast_info['transaction'],
                    'exceptions_raised': ast_info['exceptions_raised'],
                    'exception_classification': ast_info['exception_classification'],
                    'existing_tests': sorted(url_name_references.get(entry.name or '', ())),
                    'confidence': confidence,
                    'uncertainties': sorted(uncertainties),
                }
            )

    endpoints.sort(key=lambda ep: (ep['route'], ep['method'], ep['url_name'] or ''))
    return endpoints


def _parse_pytest_ini(base_dir: Path) -> dict[str, Any]:
    ini_path = base_dir / 'pytest.ini'
    if not ini_path.is_file():
        return {
            'config_file': None,
            'settings_module': None,
            'python_files': None,
            'testpaths': [],
        }
    parser = configparser.ConfigParser()
    try:
        parser.read(ini_path, encoding='utf-8')
    except (OSError, configparser.Error):
        return {
            'config_file': 'pytest.ini',
            'settings_module': None,
            'python_files': None,
            'testpaths': [],
        }
    section = parser['pytest'] if 'pytest' in parser else {}
    raw_paths = section.get('testpaths', '')
    return {
        'config_file': 'pytest.ini',
        'settings_module': section.get('DJANGO_SETTINGS_MODULE') or None,
        'python_files': section.get('python_files') or None,
        'testpaths': [p for p in raw_paths.split() if p],
    }


def _matches_test_filename(path: Path) -> bool:
    name = path.name
    return name == 'tests.py' or name.startswith('test_') or name.endswith('_tests.py')


def _is_pytest_fixture(func_node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for dec in func_node.decorator_list:
        target = dec.func if isinstance(dec, ast.Call) else dec
        chain = _attr_chain(target)
        if chain in {'pytest.fixture', 'fixture'}:
            return True
    return False


def _uses_django_db_transaction(func_node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for dec in func_node.decorator_list:
        if isinstance(dec, ast.Call):
            chain = _attr_chain(dec.func)
            if chain and chain.endswith('django_db'):
                for kw in dec.keywords:
                    if (
                        kw.arg == 'transaction'
                        and isinstance(kw.value, ast.Constant)
                        and kw.value.value is True
                    ):
                        return True
    return False


def _discover_testing_infra(
    base_dir: Path,
    model_name_to_labels: dict[str, set[str]],
    ast_cache: dict[Path, ast.Module | None],
    findings: list[dict[str, Any]],
) -> dict[str, Any]:
    pytest_cfg = _parse_pytest_ini(base_dir)
    test_files: list[str] = []
    fixtures: list[dict[str, Any]] = []
    api_client_classes: set[str] = set()
    uses_reverse = False
    uses_django_db_tx = False
    url_name_references: dict[str, set[str]] = {}
    has_conftest = False
    seed_commands: list[dict[str, Any]] = []
    test_data_builders: list[dict[str, Any]] = []

    for py_file in _iter_local_python_files(base_dir):
        rel = _relpath_str(py_file, base_dir) or py_file.name
        is_conftest = py_file.name == 'conftest.py'
        is_test_file = _matches_test_filename(py_file)
        is_mgmt_command = 'management/commands/' in rel and py_file.name != '__init__.py'

        if is_conftest:
            has_conftest = True

        if is_mgmt_command:
            tree = _get_cached_ast(py_file, base_dir, ast_cache, findings)
            if tree is not None:
                has_atomic = False
                models_ref: set[str] = set()
                const_names: list[str] = []
                for node in tree.body:
                    if isinstance(node, ast.Assign):
                        for target in node.targets:
                            if isinstance(target, ast.Name) and target.id.isupper():
                                const_names.append(target.id)
                for node in ast.walk(tree):
                    if isinstance(node, ast.With) and any(
                        _is_atomic_call_or_ref(item.context_expr) for item in node.items
                    ):
                        has_atomic = True
                    elif isinstance(node, ast.FunctionDef):
                        if any(_is_method_decorator_atomic(d) for d in node.decorator_list):
                            has_atomic = True
                    elif isinstance(node, ast.Call):
                        chain = _attr_chain(node.func) or ''
                        parts = chain.split('.')
                        if (
                            len(parts) >= 3
                            and parts[1] == 'objects'
                            and parts[2] in _ORM_QUERY_METHODS
                            and parts[0] in model_name_to_labels
                        ):
                            models_ref.update(model_name_to_labels[parts[0]])
                if models_ref or any('SEED' in name for name in const_names):
                    seed_commands.append(
                        {
                            'name': py_file.stem,
                            'source_file': rel,
                            'has_atomic': has_atomic,
                            'models_referenced': sorted(models_ref),
                            'constant_names': sorted(const_names),
                        }
                    )

        if not (is_test_file or is_conftest):
            continue

        if is_test_file:
            test_files.append(rel)

        tree = _get_cached_ast(py_file, base_dir, ast_cache, findings)
        if tree is None:
            continue

        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                args = [a.arg for a in node.args.args]
                if _is_pytest_fixture(node):
                    uses_db = 'db' in args or 'transactional_db' in args
                    uses_api_client = False
                    for sub in ast.walk(node):
                        if isinstance(sub, ast.Call):
                            chain = _attr_chain(sub.func) or ''
                            if chain.endswith('APIClient') or chain.endswith('APIRequestFactory'):
                                uses_api_client = True
                                api_client_classes.add(chain.rsplit('.', 1)[-1])
                    fixtures.append(
                        {
                            'name': node.name,
                            'source_file': rel,
                            'line': node.lineno,
                            'args': args,
                            'uses_db': uses_db,
                            'uses_api_client': uses_api_client,
                        }
                    )
                elif node.name.startswith('test_'):
                    if _uses_django_db_transaction(node):
                        uses_django_db_tx = True
                    for sub in ast.walk(node):
                        if isinstance(sub, ast.Call):
                            chain = _attr_chain(sub.func) or ''
                            if chain.endswith('APIClient') or chain.endswith('APIRequestFactory'):
                                api_client_classes.add(chain.rsplit('.', 1)[-1])
                            elif chain == 'reverse' and sub.args:
                                uses_reverse = True
                                url_name = _extract_constant_str(sub.args[0])
                                if url_name:
                                    url_name_references.setdefault(url_name, set()).add(
                                        f'{rel}::{node.name}'
                                    )
                elif node.name.startswith(('_seed_', 'build_', 'make_', 'create_')):
                    models_ref: set[str] = set()
                    for sub in ast.walk(node):
                        if isinstance(sub, ast.Call):
                            chain = _attr_chain(sub.func) or ''
                            parts = chain.split('.')
                            if (
                                len(parts) >= 3
                                and parts[1] == 'objects'
                                and parts[2] in _ORM_QUERY_METHODS
                                and parts[0] in model_name_to_labels
                            ):
                                models_ref.update(model_name_to_labels[parts[0]])
                    if models_ref:
                        test_data_builders.append(
                            {
                                'name': node.name,
                                'source_file': rel,
                                'line': node.lineno,
                                'args': args,
                                'models_referenced': sorted(models_ref),
                            }
                        )

    fixtures.sort(key=lambda f: (f['source_file'], f['name']))
    seed_commands.sort(key=lambda s: (s['source_file'], s['name']))
    test_data_builders.sort(key=lambda b: (b['source_file'], b['name']))

    return {
        **pytest_cfg,
        'has_conftest': has_conftest,
        'test_files': sorted(test_files),
        'fixtures': fixtures,
        'api_client_classes': sorted(api_client_classes),
        'uses_reverse': uses_reverse,
        'uses_django_db_transaction': uses_django_db_tx,
        'url_name_references': {
            name: sorted(refs) for name, refs in sorted(url_name_references.items())
        },
        'seed_commands': seed_commands,
        'test_data_builders': test_data_builders,
    }


def _discover_project_metadata(base_dir: Path, local_app_labels: set[str]) -> dict[str, Any]:
    drf_cfg = getattr(settings, 'REST_FRAMEWORK', None)
    drf_dict = drf_cfg if isinstance(drf_cfg, dict) else {}
    default_auth = drf_dict.get('DEFAULT_AUTHENTICATION_CLASSES')
    default_perm = drf_dict.get('DEFAULT_PERMISSION_CLASSES')
    bfl_cfg = getattr(settings, 'BFL', None)
    bfl_mode = None
    if isinstance(bfl_cfg, dict):
        raw_mode = bfl_cfg.get('delivery_mode')
        if raw_mode in {'sync', 'async'}:
            bfl_mode = raw_mode
        elif raw_mode is not None:
            bfl_mode = 'unknown'

    databases = getattr(settings, 'DATABASES', {})
    default_db = databases.get('default', {}) if isinstance(databases, dict) else {}
    db_engine = str(default_db.get('ENGINE') or 'unknown') if isinstance(default_db, dict) else 'unknown'

    return {
        'settings_module': str(getattr(settings, 'SETTINGS_MODULE', '') or 'unknown'),
        'base_dir_name': base_dir.name,
        'db_engine': db_engine,
        'installed_apps': list(getattr(settings, 'INSTALLED_APPS', ())),
        'local_apps': sorted(local_app_labels),
        'drf': {
            'configured': isinstance(drf_cfg, dict),
            'exception_handler': drf_dict.get('EXCEPTION_HANDLER') or None,
            'default_authentication_classes': list(default_auth)
            if isinstance(default_auth, (list, tuple))
            else [],
            'default_permission_classes': list(default_perm)
            if isinstance(default_perm, (list, tuple))
            else [],
            'uses_default_open_permissions': not bool(default_perm),
        },
        'middleware': list(getattr(settings, 'MIDDLEWARE', ())),
        'has_bfl_settings': isinstance(bfl_cfg, dict),
        'bfl_delivery_mode': bfl_mode,
    }


def analyze_django_app(
    *,
    base_dir: str | Path | None = None,
    url_patterns: list[Any] | None = None,
    include_admin: bool = False,
) -> dict[str, Any]:
    """Run read-only static analysis and return a deterministic JSON-serializable report."""
    resolved_base = _resolve_base_dir(base_dir)
    findings: list[dict[str, Any]] = []
    ast_cache: dict[Path, ast.Module | None] = {}

    models_map, local_app_labels, model_name_to_labels, json_field_names = _discover_models(
        resolved_base
    )
    api_exceptions = _discover_api_exceptions(resolved_base, ast_cache, findings)
    testing = _discover_testing_infra(
        resolved_base, model_name_to_labels, ast_cache, findings
    )
    endpoints = _discover_endpoints(
        resolved_base,
        url_patterns,
        include_admin,
        model_name_to_labels,
        json_field_names,
        api_exceptions,
        testing['url_name_references'],
        ast_cache,
        findings,
    )
    project = _discover_project_metadata(resolved_base, local_app_labels)

    findings.sort(
        key=lambda f: (
            f['source_file'] or '',
            f['line'] if isinstance(f['line'], int) else -1,
            f['kind'],
            f['summary'],
        )
    )

    return {
        'schema_version': SCHEMA_VERSION,
        'project': project,
        'endpoints': endpoints,
        'models': models_map,
        'api_exceptions': api_exceptions,
        'testing': testing,
        'findings': findings,
        'summary': {
            'endpoint_count': len(endpoints),
            'model_count': len(models_map),
            'test_file_count': len(testing['test_files']),
            'fixture_count': len(testing['fixtures']),
            'seed_command_count': len(testing['seed_commands']),
            'api_exception_count': len(api_exceptions),
            'finding_count': len(findings),
        },
    }


def format_analysis_summary(report: dict[str, Any]) -> str:
    """Format a concise human-readable summary of an analyzer report."""
    project = report['project']
    summary = report['summary']
    lines = [
        f"BFL Static Analysis Summary (schema {report['schema_version']})",
        f"Project: {project['base_dir_name']} ({project['settings_module']})",
        f"Local apps: {', '.join(project['local_apps']) or 'none'}",
        (
            f"DRF exception handler: "
            f"{project['drf']['exception_handler'] or 'default'}"
        ),
        (
            f"Endpoints: {summary['endpoint_count']} | "
            f"Models: {summary['model_count']} | "
            f"APIExceptions: {summary['api_exception_count']}"
        ),
        (
            f"Test files: {summary['test_file_count']} | "
            f"Fixtures: {summary['fixture_count']} | "
            f"Seed commands: {summary['seed_command_count']} | "
            f"Findings: {summary['finding_count']}"
        ),
    ]
    if report['endpoints']:
        lines.append('')
        lines.append('Discovered endpoints:')
        for ep in report['endpoints']:
            mode = ep['exception_classification']['response_mode']
            tx = ' [atomic]' if ep['transaction']['uses_atomic'] else ''
            lines.append(
                f"  - {ep['method']:6} /{ep['route']} "
                f"({ep['url_name'] or 'unnamed'}) -> {ep['view']['name']} "
                f"[mode={mode}, conf={ep['confidence']}]{tx}"
            )
    if report['findings']:
        lines.append('')
        lines.append('Findings:')
        for item in report['findings']:
            loc = item['source_file'] or 'unknown'
            if item['line'] is not None:
                loc = f"{loc}:{item['line']}"
            lines.append(f"  - [{item['severity']}] {loc}: {item['summary']}")
    return '\n'.join(lines)
