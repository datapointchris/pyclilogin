"""The refresh token the identity provider refused, noted beside the refresh lock so it is sent once.

`invalid_grant` means the grant is gone: the token was revoked, expired, or
presented after its rotation. Presenting it again earns the same refusal, so
every later command on the machine would send one more refused request until a
person logs in. One revoked grant drew 791 refused requests in 20 minutes on
2026-12-25, measured in the provider's access log.

The record names the token by its SHA-256 rather than holding it. A login stores
a new refresh token with another digest. So a login clears nothing: `check`
removes a record naming another token.

Only `invalid_grant` is recorded. A provider may send another code, such as
`invalid_client` while a client's registration is being fixed, and that may clear
without a login. A 5xx, a 429 or an unreachable provider states nothing about the
grant at all.

The file's name and fields are goclilogin's, so both libraries read one record.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

from . import atomic_write
from .errors import RefusedEarlier
from .errors import TokenRefused

RECORDED_CODE = 'invalid_grant'


def refresh_token_digest(token):
    return hashlib.sha256(token.refresh_token.encode()).hexdigest()


@dataclass(frozen=True)
class RefusalRecord:
    """The record for one client, in the refresh lock's directory. No directory records nothing."""

    state_dir: Path | str | None
    client_id: str
    login_command: str = ''

    @property
    def path(self):
        return Path(self.state_dir) / f'{self.client_id}.refused-refresh-token.json' if self.state_dir else None

    def check(self, stored):
        """Raise `RefusedEarlier` where the record names `stored`'s refresh token."""
        if self.path is None:
            return
        try:
            recorded = json.loads(self.path.read_text())
            names_this_token = recorded['refresh_token_sha256'] == refresh_token_digest(stored)
            refused_at = dt.datetime.fromisoformat(recorded['refused_at'])
        except FileNotFoundError:
            return
        except (OSError, ValueError, KeyError, TypeError):
            names_this_token = False
        if not names_this_token:
            with contextlib.suppress(OSError):
                self.path.unlink()
            return
        raise RefusedEarlier(recorded['error_code'], recorded.get('error_description', ''), refused_at, self.login_command)

    def record(self, stored, error):
        """Write the record where `error` refused `stored`'s refresh token with `invalid_grant`.

        A record that cannot be written costs only the requests it would have
        saved, so a failure to write it is not raised.
        """
        if self.path is None or not isinstance(error, TokenRefused) or error.error != RECORDED_CODE:
            return
        recorded = {
            'refresh_token_sha256': refresh_token_digest(stored),
            'refused_at': dt.datetime.now(dt.UTC).isoformat(),
            'status': error.status,
            'error_code': error.error,
        }
        if error.description:
            recorded['error_description'] = error.description
        with contextlib.suppress(OSError):
            atomic_write.replace(self.path, json.dumps(recorded), directory_mode=0o700, file_mode=0o600)
