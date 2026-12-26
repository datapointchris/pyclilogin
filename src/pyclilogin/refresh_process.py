"""A refresh finished in a process of its own, so a killed caller cannot strand a rotated token.

The caller starts this module under its own interpreter as the detach process.
That process starts it again as the refresh process, in a new session, and
exits. The refresh process is then no child of the caller, and no signal sent to
the caller's process group or tree reaches it. It ignores SIGHUP, SIGINT and
SIGTERM, refreshes under the machine-wide lock, stores the token, and answers
through a pipe:

    caller ──▶ detach ──▶ refresh (new session)
       ▲                     │ lock, refresh, store
       └──── answer pipe ────┘ "ready", then the JSON answer

The refresh process writes `ready` once it has rebuilt the provider and the
store, before it sends anything. An answer that never reached `ready` proves no
request left, so the caller refreshes in its own process instead. That covers a
host whose interpreter cannot import this package. A caller killed after
`ready` leaves the refresh process to finish and store the token.

The caller rebuilds the answer's failure as the error it was, so `except
TokenRefused` and the rest match as they would in the caller's process.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import signal
import subprocess
import sys

from .errors import KeyringRefused
from .errors import LoginError
from .errors import NotLoggedIn
from .errors import ProviderUnreachable
from .errors import RefreshProcessFailed
from .errors import RefusedEarlier
from .errors import StoreFailed
from .errors import TokenRefused
from .provider import Provider
from .provider import Token
from .store import AbsentKeyring
from .store import StoreSharing
from .store import TokenStore
from .store import store_sharing

REQUEST_VARIABLE = 'PYCLILOGIN_REFRESH_REQUEST'
READY = b'ready\n'
DETACH = 'detach'
REFRESH = 'refresh'


def module_name():
    return __spec__.name if __spec__ is not None else __name__


def own_command(role):
    # -P leaves the working directory off sys.path, so a file planted there
    # cannot shadow a module this process imports.
    return [sys.executable, '-P', '-m', module_name(), role]


def can_rebuild(provider, store):
    """True where a refresh process can rebuild `provider` and `store` from what it is told.

    It cannot on Windows, under an interpreter it cannot start again, for a
    provider of another type or one handed an HTTP client, or for a store only
    this process holds.
    """
    return (
        os.name == 'posix'
        and bool(sys.executable)
        and not getattr(sys, 'frozen', False)
        and type(provider) is Provider
        and provider.client is None
        and store_sharing(store) is not None
    )


def refresh(provider, store, client_id, state_dir):
    """The token a refresh process stored, None where no refresh process sent anything, or the error it answered."""
    reader, writer = os.pipe()
    request = {
        'issuer': provider.issuer,
        'provider_client_id': provider.client_id,
        'scopes': list(provider.scopes),
        'user_agent': provider.user_agent,
        'keyring_service': store.service,
        'store_dir': str(store.state_dir) if store.state_dir else None,
        'platform': store.platform,
        'login_command': store.login_command,
        'sharing': str(store_sharing(store)),
        'client_id': client_id,
        'lock_dir': str(state_dir) if state_dir else None,
        'answer_fd': writer,
    }
    try:
        detach = subprocess.Popen(
            own_command(DETACH),
            env={**os.environ, REQUEST_VARIABLE: json.dumps(request)},
            pass_fds=(writer,),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except OSError:
        os.close(reader)
        return None
    finally:
        os.close(writer)
    # The pipe ends once the detach process and the refresh process have both
    # closed it, which the refresh process does as it exits.
    with os.fdopen(reader, 'rb') as answers:
        data = answers.read()
    detach.wait()
    if not data.startswith(READY):
        return None
    try:
        answer = json.loads(data[len(READY) :])
    except ValueError:
        answer = None
    if not isinstance(answer, dict):
        raise RefreshProcessFailed('the refresh process ended without an answer; run the command again to read what it stored')
    if answer.get('not_started'):
        return None
    token = Token.from_json(answer['token']) if answer.get('token') else None
    if answer.get('failure'):
        raise rebuild(answer['failure'], token)
    if token is None:
        raise RefreshProcessFailed('the refresh process answered with no token')
    return token


def describe(error):
    """`error` as the answer's failure, carrying every field its rebuild needs."""
    failure = {'kind': type(error).__name__, 'message': str(error)}
    if isinstance(error, TokenRefused):
        failure.update(error=error.error, description=error.description, status=error.status, login_command=error.login_command)
    if isinstance(error, RefusedEarlier):
        failure.update(refused_at=error.refused_at.isoformat())
    return failure


def rebuild(failure, token):
    """Raise-ready copy of a refresh process's failure, of the type that process raised."""
    kind, message = failure.get('kind'), failure.get('message', '')
    if kind == 'RefusedEarlier':
        refused_at = dt.datetime.fromisoformat(failure['refused_at'])
        return RefusedEarlier(failure['error'], failure.get('description', ''), refused_at, failure.get('login_command', ''))
    if kind == 'TokenRefused':
        return TokenRefused(
            failure['error'],
            failure.get('description', ''),
            status=failure.get('status', 0),
            login_command=failure.get('login_command', ''),
        )
    if kind == 'StoreFailed':
        return StoreFailed(message, token=token)
    if kind == 'ProviderUnreachable':
        return ProviderUnreachable(message)
    if kind == 'KeyringRefused':
        return KeyringRefused(message)
    return RefreshProcessFailed(f'the refresh process failed: {message}')


def start_refresh_process():
    """The detach process: start the refresh process in a new session and exit without waiting."""
    request = json.loads(os.environ[REQUEST_VARIABLE])
    answer_fd = int(request['answer_fd'])
    subprocess.Popen(
        own_command(REFRESH),
        pass_fds=(answer_fd,),
        start_new_session=True,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return 0


def serve_refresh():
    """The refresh process: refresh under the lock, store the token, and answer whatever happens to the caller."""
    for number in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
        signal.signal(number, signal.SIG_IGN)
    from .session import refresh_stored_token

    request = json.loads(os.environ[REQUEST_VARIABLE])
    answer_fd = int(request['answer_fd'])
    provider = Provider(
        issuer=request['issuer'],
        client_id=request['provider_client_id'],
        scopes=tuple(request['scopes']),
        user_agent=request['user_agent'],
    )
    backend = AbsentKeyring() if request['sharing'] == StoreSharing.FILE else None
    store = TokenStore(
        request['keyring_service'],
        request['store_dir'],
        platform=request['platform'],
        login_command=request['login_command'],
        **({'backend': backend} if backend is not None else {}),
    )
    with os.fdopen(answer_fd, 'wb') as answer:
        write(answer, READY)
        reply: dict[str, object]
        try:
            token = refresh_stored_token(provider, store, request['client_id'], request['lock_dir'])
        except NotLoggedIn:
            reply = {'not_started': True}
        except StoreFailed as error:
            reply = {'failure': describe(error), 'token': error.token.to_json() if error.token else None}
        except LoginError as error:
            reply = {'failure': describe(error)}
        except Exception as error:
            reply = {'failure': {'kind': 'unexpected', 'message': f'{type(error).__name__}: {error}'}}
        else:
            reply = {'token': token.to_json()}
        write(answer, json.dumps(reply).encode())
    return 0


def write(answer, data):
    """Write to the caller, who may be gone. The token is stored either way, so a closed pipe changes nothing."""
    try:
        answer.write(data)
        answer.flush()
    except BrokenPipeError:
        pass


if __name__ == '__main__':
    role = sys.argv[1] if len(sys.argv) > 1 else ''
    if role == DETACH:
        sys.exit(start_refresh_process())
    if role == REFRESH:
        sys.exit(serve_refresh())
    sys.exit(f'{module_name()} is started by pyclilogin with a role, {DETACH} or {REFRESH}')
