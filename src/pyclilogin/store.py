"""Where the token is kept: the OS keychain, or a mode-600 file where there is none.

A keyring that fails has two causes, and they need opposite answers.

- **No keyring at all.** A Linux host with no Secret Service fails before any
  request is made. The token goes to `token.json` in the state directory, and
  `save` returns `FILE` so the command says so at the moment it happens.
- **A keyring that refuses.** A macOS login keychain locked to an SSH session is
  present and will not answer. Writing plaintext there would outlive the lock,
  because `load` prefers the keyring only while it holds something. So `save`
  refuses with the fix instead.

Only macOS can tell the two apart, because every Mac has a login keychain. A
Secret Service error says nothing about whether the bus exists, so it stays
unattributed and keeps the fallback.

Some Secret Service failures reach the store as jeepney's `DBusErrorResponse`
rather than a `KeyringError`. One case is a D-Bus activation entry that names a
systemd unit the host lacks. secretstorage maps only some D-Bus errors to its own
exceptions, and keyring wraps only those. So the store catches both.

## How a locked keychain is recognized

The `keyring` library reaches the keychain through the Security framework. A
session that cannot show the unlock dialog gets OSStatus -25308,
`errSecInteractionNotAllowed`. The library maps no exception to that status, so
it raises its generic error with the status as `args[0]`, wrapped in a
`KeyringError`. `diagnose` walks the chain for that number. No message text is
parsed, so nothing about it can drift with a wording change.

A delete of an item the keychain does not hold fails the same way, with
OSStatus -25300, `errSecItemNotFound`. `delete` reads that status as nothing
stored, and every other failure of a keychain that exists as a refusal.
"""

from __future__ import annotations

import enum
import json
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

import keyring
import keyring.errors

from . import atomic_write
from .errors import KeyringRefused
from .errors import NotLoggedIn
from .errors import StoreFailed
from .provider import Token

try:
    from jeepney.wrappers import DBusErrorResponse
except ImportError:
    KEYRING_FAILURES: tuple[type[Exception], ...] = (keyring.errors.KeyringError,)
else:
    KEYRING_FAILURES = (keyring.errors.KeyringError, DBusErrorResponse)

TOKEN_FILE = 'token.json'
ERR_SEC_INTERACTION_NOT_ALLOWED = -25308
ERR_SEC_ITEM_NOT_FOUND = -25300


class Backend(enum.StrEnum):
    KEYRING = 'OS keyring'
    FILE = 'file'


class Cause(enum.Enum):
    UNATTRIBUTED = 'unattributed'
    LOCKED = 'locked'
    REFUSED = 'refused'

    @property
    def keyring_present(self):
        return self in (Cause.LOCKED, Cause.REFUSED)


@dataclass(frozen=True)
class Diagnosis:
    cause: Cause
    reason: str


class KeyringBackend(Protocol):
    """The three calls the `keyring` module exposes, spelled as it spells them."""

    def set_password(self, service_name: str, username: str, password: str) -> None: ...
    def get_password(self, service_name: str, username: str) -> str | None: ...
    def delete_password(self, service_name: str, username: str) -> None: ...


class AbsentKeyring:
    """A host with no keyring: every call fails before reaching anything, so the store keeps its tokens in the file.

    A refresh process can rebuild a store on this backend, which no in-memory
    keyring allows. So a test of a refresh across processes stores its tokens
    here, and never in the machine's real keychain.
    """

    def set_password(self, service_name, username, password):
        raise keyring.errors.NoKeyringError('no keyring backend: the store keeps its tokens in the file')

    def get_password(self, service_name, username):
        return None

    def delete_password(self, service_name, username):
        raise keyring.errors.PasswordDeleteError('no keyring backend holds a password')


class StoreSharing(enum.StrEnum):
    """How another process reaches the same tokens as a `TokenStore`."""

    KEYRING = 'keyring'
    FILE = 'file'


def store_sharing(store):
    """How a refresh process rebuilds `store`, or None where only this process holds its tokens.

    A store over `AbsentKeyring` is rebuilt over the file alone. A store over the
    `keyring` module is rebuilt over that module where `keyring_is_shared` says
    so. Any other backend is an object only this process holds.
    """
    if type(store) is not TokenStore:
        return None
    if isinstance(store.backend, AbsentKeyring):
        return StoreSharing.FILE
    if store.backend is keyring and keyring_is_shared():
        return StoreSharing.KEYRING
    return None


def keyring_is_shared():
    """True where another process reaches the same keyring as this one.

    A test may stand in for the keyring three ways: set a `MemoryKeyring`, patch
    the `keyring` module's functions, or set a fake process keyring. Only the
    test's process sees the stand-in. A refresh process would read the machine's
    real keychain instead, and could refresh a real login against the test's
    provider. So under pytest, or with a stand-in in place, the answer is no.
    """
    if 'PYTEST_CURRENT_TEST' in os.environ:
        return False
    if keyring.get_password is not keyring.core.get_password or keyring.set_password is not keyring.core.set_password:
        return False
    from .testing import MemoryKeyring

    return not isinstance(keyring.get_keyring(), MemoryKeyring)


def error_chain(error):
    """The error and every error it was raised from."""
    seen = set()
    while error is not None and id(error) not in seen:
        seen.add(id(error))
        yield error
        error = error.__cause__ or error.__context__


def carries_status(error, status):
    """True when `error`, or an error it was raised from, carries the OSStatus `status`."""
    return any(cause.args and cause.args[0] == status for cause in error_chain(error))


def diagnose(platform, error):
    """Attribute a keyring failure before blaming either cause.

    `platform` is a parameter rather than a read of `sys.platform`, so the macOS
    branch runs in a test on any host.
    """
    if platform == 'darwin':
        if carries_status(error, ERR_SEC_INTERACTION_NOT_ALLOWED):
            return Diagnosis(
                Cause.LOCKED,
                'the login keychain is locked and this session cannot prompt to unlock it'
                ' — run `security unlock-keychain` in this session first'
                ' (an SSH session is the usual way to land here: it does not inherit the console session'
                "'s keychain access)",
            )
        return Diagnosis(Cause.REFUSED, f'the login keychain refused: {error}')
    return Diagnosis(Cause.UNATTRIBUTED, f'the OS keyring is unavailable ({error})')


class FileStore:
    """Tokens in a mode-600 JSON file, keyed by client id like the keyring."""

    def __init__(self, state_dir):
        # No state directory is no private place for a secret, so the store
        # refuses rather than dropping a token somewhere world-readable.
        self.path = Path(state_dir) / TOKEN_FILE if state_dir else None

    def get(self, client_id):
        if self.path is None:
            return None
        stored = load(self.path).get(client_id)
        return stored_token(stored, f'{self.path} under {client_id}') if stored else None

    def set(self, client_id, token):
        if self.path is None:
            raise StoreFailed('there is no state directory to store a token in; set XDG_STATE_HOME')
        tokens = load(self.path)
        tokens[client_id] = token.to_json()
        write(self.path, tokens)

    def delete(self, client_id):
        """True when a token was removed."""
        if self.path is None:
            return False
        tokens = load(self.path)
        if client_id not in tokens:
            return False
        del tokens[client_id]
        write(self.path, tokens)
        return True


def load(path):
    try:
        text = path.read_text()
    except FileNotFoundError:
        return {}
    except OSError as error:
        raise StoreFailed(f'cannot read {path}: {error}') from error
    try:
        tokens = json.loads(text)
    except json.JSONDecodeError as error:
        # Read as empty, a corrupt file reports "not logged in" for a token
        # sitting right there, and the next login overwrites it.
        raise StoreFailed(f'{path} is not readable as JSON: {error}') from error
    if not isinstance(tokens, dict):
        raise StoreFailed(f'{path} is not a JSON object of tokens by client id')
    return tokens


def stored_token(data, where):
    """`data` as a `Token`, or `StoreFailed` naming `where` it was kept."""
    if not isinstance(data, dict):
        raise StoreFailed(f'{where} holds a token that is not a JSON object')
    try:
        return Token.from_json(data)
    except (TypeError, ValueError) as error:
        raise StoreFailed(f'{where} holds a token that cannot be read: {error}') from error


def write(path, tokens):
    """Replace the file atomically at mode 0600, in a directory created 0700.

    The mode is passed explicitly because it is what keeps the token from being
    world-readable, so it is stated rather than left as a property of `mkstemp`.
    """
    atomic_write.replace(path, json.dumps(tokens, indent=2), directory_mode=0o700, file_mode=0o600)


class TokenStore:
    """The keyring under one service name, with the file as its fallback.

    `login_command` is what a not-logged-in refusal tells the user to run.
    """

    def __init__(self, service, state_dir, backend: KeyringBackend = keyring, platform=sys.platform, login_command=''):
        self.service = service
        self.backend = backend
        self.state_dir = state_dir
        self.file = FileStore(state_dir)
        self.platform = platform
        self.login_command = login_command

    @property
    def file_path(self):
        return self.file.path

    def save(self, client_id, token):
        """Store the token and return which backend took it."""
        try:
            self.backend.set_password(self.service, client_id, json.dumps(token.to_json()))
            return Backend.KEYRING
        except KEYRING_FAILURES as error:
            diagnosis = diagnose(self.platform, error)
        if diagnosis.cause.keyring_present:
            raise KeyringRefused(diagnosis.reason)
        try:
            self.file.set(client_id, token)
        except StoreFailed as error:
            raise StoreFailed(f'{diagnosis.reason}, and the fallback file failed: {error}') from error
        return Backend.FILE

    def load(self, client_id):
        """The stored token and its backend, or `NotLoggedIn`.

        The keyring wins whenever it holds something, so a host that gains a
        Secret Service later moves onto it with no re-login.
        """
        keyring_error = None
        try:
            raw = self.backend.get_password(self.service, client_id)
        except KEYRING_FAILURES as error:
            raw, keyring_error = None, error
        if raw:
            where = f'the keyring entry {self.service} under {client_id}'
            try:
                data = json.loads(raw)
            except json.JSONDecodeError as error:
                raise StoreFailed(f'{where} is not readable as JSON: {error}') from error
            return stored_token(data, where), Backend.KEYRING
        stored = self.file.get(client_id)
        if stored is not None:
            return stored, Backend.FILE
        reason = diagnose(self.platform, keyring_error).reason if keyring_error is not None else ''
        raise NotLoggedIn(client_id, reason, self.login_command)

    def delete(self, client_id):
        """Forget the token in both stores, so a file token cannot outlive the logout.

        A keychain that exists and refuses the delete raises `KeyringRefused`,
        even when the file held a token and was cleared. Its entry is still
        there, so reporting the logout as done, or as nothing stored, would leave
        a token the user believes is gone.

        This machine forgets the grant. The provider is not asked to revoke it.
        """
        keyring_error = None
        try:
            self.backend.delete_password(self.service, client_id)
        except KEYRING_FAILURES as error:
            keyring_error = error
        from_file = self.file.delete(client_id)
        if keyring_error is not None:
            held_nothing = self.platform == 'darwin' and carries_status(keyring_error, ERR_SEC_ITEM_NOT_FOUND)
            diagnosis = diagnose(self.platform, keyring_error)
            if diagnosis.cause.keyring_present and not held_nothing:
                raise KeyringRefused(diagnosis.reason)
        if keyring_error is not None and not from_file:
            raise NotLoggedIn(client_id, login_command=self.login_command)
