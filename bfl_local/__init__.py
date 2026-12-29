"""Local static analyzer, recipe workflow, generator, and verifier for BFL.

Uses lazy attribute loading (PEP 562) so importing submodules stays fast and
free of unnecessary Django initialization.
"""

_MODEL_EXPORTS = frozenset(
    {
        'ContractMatch',
        'DEFAULT_WORKFLOW_CONFIG',
        'SAFE_EXCEPTION_IMPORTS',
        'TestContract',
        'WorkflowConfig',
        'is_allowed_exception_mapping',
        'is_safe_explicit_exception_import',
        'validate_multipart_upload',
    }
)
_GENERATOR_EXPORTS = frozenset(
    {
        'ContractNotFoundError',
        'GeneratedTest',
        'GeneratedTestValidationError',
        'InvalidIncidentMetadataError',
        'generate_test_for_incident',
        'match_contract',
        'normalize_route',
        'validate_generated_test_code',
        'validate_incident_metadata',
    }
)
_STORE_EXPORTS = frozenset(
    {
        'APPROVED_SCHEMA_VERSION',
        'ApprovedStoreError',
        'DEFAULT_APPROVED_STORE_PATH',
        'load_approved_contracts_by_key',
        'load_approved_store',
        'recipe_to_test_contract',
        'save_approved_contract',
        'validate_approved_recipe',
    }
)
_VERIFIER_EXPORTS = frozenset(
    {
        'DEFAULT_PYTEST_TIMEOUT',
        'GENERATOR_VERSION',
        'classify_pytest_outcome',
        'parse_junit_result',
        'run_local_pytest',
    }
)

__all__ = sorted(_MODEL_EXPORTS | _GENERATOR_EXPORTS | _STORE_EXPORTS | _VERIFIER_EXPORTS)


def __getattr__(name):
    if name in _MODEL_EXPORTS:
        from . import models

        return getattr(models, name)
    if name in _GENERATOR_EXPORTS:
        from . import generator

        return getattr(generator, name)
    if name in _STORE_EXPORTS:
        from . import approved_store

        return getattr(approved_store, name)
    if name in _VERIFIER_EXPORTS:
        from . import verifier

        return getattr(verifier, name)
    raise AttributeError(f'module {__name__!r} has no attribute {name!r}')
