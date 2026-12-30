"""Host-agnostic runtime helpers for generated regression tests.

Contains zero benchmark-specific imports or Django model references.
"""

from __future__ import annotations

import re
import struct
from typing import Any
import zlib

_SAFE_PNG_NAME_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.png$')
_MAX_SYNTHETIC_DIM = 64


def disable_bfl_reporting(settings_obj: Any = None) -> None:
    """Disable BFL SDK reporting for generated tests even if .env is loaded.

    When ``settings_obj`` is omitted, uses ``django.conf.settings`` directly so
    non-database tests do not require pytest-django's ``settings`` fixture.
    """
    if settings_obj is None:
        from django.conf import settings as django_settings

        settings_obj = django_settings

    current = getattr(settings_obj, 'BFL', {})
    base = dict(current) if isinstance(current, dict) else {}
    settings_obj.BFL = {
        **base,
        'enabled': False,
        'url': '',
        'api_key': '',
    }
    try:
        from bfl_sdk.django.middleware import reset_django_client
    except ImportError:
        return
    reset_django_client()


def no_fixture() -> dict[str, Any]:
    """Host-agnostic empty fixture builder returning no path kwargs."""
    return {'path_kwargs': {}}


DEFAULT_FIXTURE_BUILDERS = {
    'no_fixture': no_fixture,
}


def run_fixture(fixture_key: str) -> dict[str, Any]:
    """Execute a default host-agnostic fixture builder by key."""
    if fixture_key not in DEFAULT_FIXTURE_BUILDERS:
        raise KeyError(f'Unknown fixture key: {fixture_key!r}')
    return DEFAULT_FIXTURE_BUILDERS[fixture_key]()


def create_test_user(username: str = 'bfl-test-user'):
    """Create (or reuse) a minimal test user with an unusable password for force_login()."""
    from django.contrib.auth import get_user_model

    user_model = get_user_model()
    required_fields = tuple(getattr(user_model, 'REQUIRED_FIELDS', ()))
    unsupported_required = [field for field in required_fields if field != 'email']
    if unsupported_required:
        raise RuntimeError(
            f'Custom user model {user_model._meta.label} requires extra field(s) '
            f'{unsupported_required}; supply a custom WorkflowConfig fixture instead.'
        )

    username_field = getattr(user_model, 'USERNAME_FIELD', 'username')
    defaults: dict[str, Any] = {}
    if 'email' in required_fields and username_field != 'email':
        defaults['email'] = f'{username}@example.invalid'
    lookup_value = (
        f'{username}@example.invalid'
        if username_field == 'email' and '@' not in username
        else username
    )
    user, _ = user_model.objects.get_or_create(
        **{username_field: lookup_value},
        defaults=defaults,
    )
    user.set_unusable_password()
    user.save(update_fields=['password'])
    return user


def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack('>I', len(data)) + chunk_type + data + struct.pack('>I', crc)


def _encode_white_rgb_png(width: int, height: int) -> bytes:
    """Encode a valid solid-white 8-bit RGB PNG using Python stdlib only."""
    ihdr = struct.pack('>IIBBBBB', width, height, 8, 2, 0, 0, 0)
    raw_row = b'\x00' + (b'\xff\xff\xff' * width)
    idat = zlib.compress(raw_row * height, level=6)
    return (
        b'\x89PNG\r\n\x1a\n'
        + _png_chunk(b'IHDR', ihdr)
        + _png_chunk(b'IDAT', idat)
        + _png_chunk(b'IEND', b'')
    )


def build_synthetic_png_upload(
    *,
    filename: str = 'synthetic.png',
    width: int = 2,
    height: int = 2,
):
    """Generate a tiny in-memory PNG SimpleUploadedFile at test runtime."""
    if not isinstance(filename, str) or '..' in filename or not _SAFE_PNG_NAME_RE.fullmatch(filename):
        raise ValueError('filename must be a safe basename ending in .png.')
    if isinstance(width, bool) or not isinstance(width, int) or not (1 <= width <= _MAX_SYNTHETIC_DIM):
        raise ValueError(f'width must be an integer between 1 and {_MAX_SYNTHETIC_DIM}.')
    if isinstance(height, bool) or not isinstance(height, int) or not (1 <= height <= _MAX_SYNTHETIC_DIM):
        raise ValueError(f'height must be an integer between 1 and {_MAX_SYNTHETIC_DIM}.')

    from django.core.files.uploadedfile import SimpleUploadedFile

    png_bytes = _encode_white_rgb_png(width, height)
    return SimpleUploadedFile(filename, png_bytes, content_type='image/png')
