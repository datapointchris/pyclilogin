"""The refresh is serialized across processes, so the grant survives a stampede, and a service stores nothing.

A port of goclilogin's pair. Eight processes start holding the same expired token
and ask for a usable one at once. The provider rotates the refresh token on every
use and revokes the whole grant when a consumed one is replayed, as RFC 9700
§ 4.14.2 requires. Its state is a file under its own lock, so the eight
processes see one server.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import fcntl
import http.server
import json
import multiprocessing
import subprocess
import sys
import threading
import time
import urllib.parse
from pathlib import Path

import keyring
import pytest
from conftest import NoKeyring

from pyclilogin import ConfigRefused
from pyclilogin import Provider
from pyclilogin import RefusedEarlier
from pyclilogin import ServiceRefused
from pyclilogin import ServiceTokenSource
from pyclilogin import Token
from pyclilogin import TokenRefused
from pyclilogin import TokenSource
from pyclilogin import TokenStore
from pyclilogin import session
from pyclilogin.store import AbsentKeyring
from pyclilogin.store import store_sharing

PROCESSES = 8
CLIENT = 'acme-cli-test'
LOGIN_COMMAND = 'acme auth login'
EXPIRED = dt.datetime(2020, 1, 1, tzinfo=dt.UTC)


class RotatingProvider:
    """A provider whose grant lives in a file, so every process refreshes against one."""

    def __init__(self, state):
        self.state = Path(state)

    def refresh(self, token):
        # Widens the window between reading the stored token and presenting it,
        # which is where the race lives.
        time.sleep(0.05)
        with open(self.state, 'r+') as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            grant = json.load(handle)
            if grant['revoked'] or token.refresh_token != grant['current']:
                grant['revoked'] = True
                handle.seek(0)
                handle.truncate()
                json.dump(grant, handle)
                raise TokenRefused('invalid_grant', 'refresh token replayed; grant revoked')
            grant['rotations'] += 1
            grant['current'] = f'rt-{grant["rotations"]}'
            handle.seek(0)
            handle.truncate()
            json.dump(grant, handle)
        return Token(f'at-{grant["rotations"]}', grant['current'], expiry=dt.datetime.now(dt.UTC) + dt.timedelta(hours=1))


def file_store(state_dir):
    return TokenStore('acme-cli', state_dir, backend=NoKeyring(), platform='linux')


def one_process(state_dir, provider_state, barrier, outcomes):
    source = TokenSource(RotatingProvider(provider_state), file_store(state_dir), CLIENT, state_dir)
    barrier.wait()
    try:
        source.token()
        outcomes.put('ok')
    except TokenRefused:
        outcomes.put('refused')


def test_with_the_lock_one_process_refreshes_and_the_rest_use_its_token(tmp_path):
    state_dir = tmp_path / 'state'
    file_store(state_dir).save(CLIENT, Token('at-0', 'rt-0', expiry=EXPIRED))
    provider_state = tmp_path / 'grant.json'
    provider_state.write_text(json.dumps({'current': 'rt-0', 'rotations': 0, 'revoked': False}))

    context = multiprocessing.get_context('fork')
    barrier = context.Barrier(PROCESSES)
    outcomes = context.Queue()
    workers = [context.Process(target=one_process, args=(state_dir, provider_state, barrier, outcomes)) for _ in range(PROCESSES)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(timeout=30)
    results = [outcomes.get(timeout=5) for _ in workers]

    assert results == ['ok'] * PROCESSES
    assert json.loads(provider_state.read_text()) == {'current': 'rt-1', 'rotations': 1, 'revoked': False}


def test_a_keyring_stand_in_keeps_the_refresh_in_the_caller(tmp_path, monkeypatch):
    """Only the test's process sees a stand-in keyring, so a refresh process would read the real keychain."""
    store = TokenStore('acme-cli', tmp_path, backend=keyring, platform='linux')
    assert store_sharing(store) is None
    monkeypatch.delenv('PYTEST_CURRENT_TEST')
    monkeypatch.setattr(keyring, 'get_password', lambda service, username: None)
    assert store_sharing(store) is None


def test_a_live_token_asks_the_provider_nothing(tmp_path):
    class Untouchable:
        def refresh(self, token):
            raise AssertionError('a live token must not be refreshed')

    store = file_store(tmp_path)
    store.save(CLIENT, Token('at', 'rt', expiry=dt.datetime.now(dt.UTC) + dt.timedelta(hours=1)))
    assert TokenSource(Untouchable(), store, CLIENT, tmp_path).token().access_token == 'at'


def test_the_lock_degrades_to_unlocked_when_the_holder_is_wedged(tmp_path):
    with session.refresh_lock(tmp_path, CLIENT) as first:
        assert first
        with session.refresh_lock(tmp_path, CLIENT, wait=0.1) as second:
            assert not second


class GrantServer:
    """The rotating grant behind HTTP, so a refresh process reaches it too. `hold` parks each refresh until `release`."""

    def __init__(self):
        self.current = 'rt-0'
        self.rotations = 0
        self.revoked = False
        self.requests = 0
        self.hold = False
        self.arrived = threading.Event()
        self.release = threading.Event()
        self.mutex = threading.Lock()
        grant = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.answer(
                    200,
                    {
                        'issuer': grant.issuer,
                        'token_endpoint': f'{grant.issuer}/token',
                        'device_authorization_endpoint': f'{grant.issuer}/device',
                    },
                )

            def do_POST(self):
                form = urllib.parse.parse_qs(self.rfile.read(int(self.headers['Content-Length'])).decode())
                with grant.mutex:
                    grant.requests += 1
                if grant.hold:
                    grant.arrived.set()
                    grant.release.wait(30)
                self.answer(*grant.refresh(form['refresh_token'][0]))

            def answer(self, status, body):
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(data)))
                self.end_headers()
                with contextlib.suppress(BrokenPipeError, ConnectionResetError):
                    self.wfile.write(data)

            def log_message(self, *args):
                pass

        self.httpd = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.issuer = f'http://127.0.0.1:{self.httpd.server_port}'
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def refresh(self, refresh_token):
        with self.mutex:
            if self.revoked or refresh_token != self.current:
                self.revoked = True
                return 400, {'error': 'invalid_grant', 'error_description': 'refresh token replayed; grant revoked'}
            self.rotations += 1
            self.current = f'rt-{self.rotations}'
            return 200, {'access_token': f'at-{self.rotations}', 'refresh_token': self.current, 'token_type': 'Bearer', 'expires_in': 3600}

    def source(self, state_dir):
        return TokenSource(Provider(issuer=self.issuer, client_id=CLIENT), file_only_store(state_dir), CLIENT, state_dir)


@pytest.fixture
def grant():
    server = GrantServer()
    yield server
    server.release.set()
    server.httpd.shutdown()


def file_only_store(state_dir):
    """A store a refresh process rebuilds from the file alone, so no test touches the machine's keychain."""
    return TokenStore('acme-cli', state_dir, backend=AbsentKeyring(), platform='linux', login_command=LOGIN_COMMAND)


def eventually(condition, seconds=15):
    deadline = time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < deadline, 'the condition never held'
        time.sleep(0.05)


CALLER = """
import json, sys
from pyclilogin import Provider, TokenSource
from pyclilogin.store import AbsentKeyring, TokenStore
args = json.loads(sys.argv[1])
store = TokenStore('acme-cli', args['state_dir'], backend=AbsentKeyring(), platform='linux')
source = TokenSource(Provider(issuer=args['issuer'], client_id=args['client_id']), store, args['client_id'], args['state_dir'])
source.in_refresh_process = args['in_refresh_process']
source.token()
"""


@pytest.mark.parametrize(('in_refresh_process', 'grant_survives'), [(True, True), (False, False)], ids=['own process', 'in the caller'])
def test_a_caller_killed_mid_refresh_leaves_the_rotated_token_stored(tmp_path, grant, in_refresh_process, grant_survives):
    state_dir = tmp_path / 'state'
    file_only_store(state_dir).save(CLIENT, Token('at-0', 'rt-0', expiry=EXPIRED))
    grant.hold = True
    args = {'issuer': grant.issuer, 'client_id': CLIENT, 'state_dir': str(state_dir), 'in_refresh_process': in_refresh_process}
    caller = subprocess.Popen([sys.executable, '-c', CALLER, json.dumps(args)])
    assert grant.arrived.wait(30)
    caller.kill()
    caller.wait()
    grant.hold = False
    grant.release.set()
    eventually(lambda: grant.rotations == 1)

    if grant_survives:
        eventually(lambda: file_only_store(state_dir).load(CLIENT)[0].refresh_token == 'rt-1')
        assert grant.source(state_dir).token().access_token == 'at-1'
        assert not grant.revoked
    else:
        assert file_only_store(state_dir).load(CLIENT)[0].refresh_token == 'rt-0'
        with pytest.raises(TokenRefused):
            grant.source(state_dir).token()
        assert grant.revoked


@pytest.mark.parametrize('in_refresh_process', [True, False], ids=['own process', 'in the caller'])
def test_a_refused_refresh_token_is_sent_once(tmp_path, grant, in_refresh_process):
    state_dir = tmp_path / 'state'
    file_only_store(state_dir).save(CLIENT, Token('at-0', 'rt-revoked', expiry=EXPIRED))
    for attempt in range(3):
        source = grant.source(state_dir)
        assert source.in_refresh_process
        source.in_refresh_process = in_refresh_process
        with pytest.raises(TokenRefused) as refused:
            source.token()
        assert refused.value.error == 'invalid_grant'
        assert refused.value.login_command == LOGIN_COMMAND
        assert isinstance(refused.value, RefusedEarlier) == (attempt > 0)
    assert grant.requests == 1

    grant.revoked, grant.current = False, 'rt-login'
    file_only_store(state_dir).save(CLIENT, Token('at-login', 'rt-login', expiry=EXPIRED))
    source = grant.source(state_dir)
    source.in_refresh_process = in_refresh_process
    assert source.token().access_token == 'at-1'
    assert grant.requests == 2


class ScriptedProvider:
    client_id = 'acme-svc-scheduler'

    def __init__(self, *answers):
        self.answers = list(answers)
        self.asked = 0

    def client_credentials(self, secret):
        self.asked += 1
        answer = self.answers.pop(0)
        if isinstance(answer, BaseException):
            raise answer
        return answer


def lasting(seconds):
    return Token(f'at-{seconds}', expiry=dt.datetime.now(dt.UTC) + dt.timedelta(seconds=seconds))


class TestTheServiceTokenSource:
    def test_a_live_token_is_reused_and_a_lapsed_one_replaced(self):
        provider = ScriptedProvider(lasting(5), lasting(300))
        source = ServiceTokenSource(provider, 's3cret')
        assert source.token().access_token == 'at-5'
        assert source.token().access_token == 'at-300'
        assert source.token().access_token == 'at-300'
        assert provider.asked == 2

    @pytest.mark.parametrize(
        ('lines', 'secret', 'repair'),
        [
            (['token_command = ["broker", "token", "acme"]'], '', 'hands out: `broker token acme`'),
            (['issuer = "https://auth.example.com"', 'client_id = "acme-svc-scheduler"'], 's3cret', '$ACME_CLIENT_SECRET'),
            (['issuer = "https://auth.example.com"', 'client_id = "acme-cli-laptop"'], '', 'Run `acme auth login`.'),
        ],
    )
    def test_a_refused_token_is_repaired_where_its_source_says(self, product, write_config, monkeypatch, lines, secret, repair):
        write_config('\n'.join(['api = "https://acme.example.com"', *lines]) + '\n')
        if secret:
            monkeypatch.setenv(product.client_secret_variable, secret)
        assert repair in product.repair(product.load())

    def test_a_token_command_beside_the_secret_is_two_credentials_for_every_command(self, product, write_config, monkeypatch):
        write_config('api = "https://acme.example.com"\ntoken_command = ["broker", "token", "acme"]\n')
        monkeypatch.setenv(product.client_secret_variable, 's3cret')
        with pytest.raises(ConfigRefused):
            product.credential(product.load())

    def test_a_refusal_names_the_client_and_the_repair_and_never_suggests_a_login(self, product):
        source = ServiceTokenSource(ScriptedProvider(TokenRefused('invalid_client', 'bad secret')), 'wrong', product.service_repair())
        with pytest.raises(ServiceRefused) as refused:
            source.token()
        assert 'acme-svc-scheduler' in str(refused.value)
        assert product.client_secret_variable in str(refused.value)
        assert 'login' not in str(refused.value)
