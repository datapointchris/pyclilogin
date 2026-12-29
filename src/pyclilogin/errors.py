"""Exceptions raised by pyclilogin.

Every failure mode has its own class, so a caller matches on a type rather than
on message text. Each is one level under `LoginError`, which is what a CLI's
entry point catches to print the message as one sentence. Every message names
what fixes it.
"""

from __future__ import annotations


class LoginError(Exception):
    """Base class for every error this package raises."""


class NotConfigured(LoginError):
    """The config file lacks a value every command needs.

    `deployment` carries the path and whatever the file did set, so a status
    command can show what is missing.
    """

    def __init__(self, message, deployment):
        self.deployment = deployment
        super().__init__(message)


class ConfigRefused(LoginError):
    """A config file, a value given in its place, or a combination of credentials that cannot be honored."""


class MetadataRefused(LoginError):
    """An API's RFC 9728 metadata could not be read, or does not name the login server it needs to."""


class ProviderUnreachable(LoginError):
    """The identity provider could not be asked, which proves nothing about the grant."""


class TokenRefused(LoginError):
    """The identity provider refused the exchange. Only an interactive login fixes it.

    `status` is the refusal's HTTP status, or 0 where no request was sent.
    `login_command` is the login the message names as the fix. It is empty where
    a login is not the fix, as when the refusal came during a login.
    """

    def __init__(self, error, description='', status=0, login_command=''):
        self.error = error
        self.description = description
        self.status = status
        self.login_command = login_command
        message = f'the identity provider refused: {error}{f" ({description})" if description else ""}'
        if login_command:
            message += f'. Run `{login_command}`.'
        super().__init__(message)


class RefusedEarlier(TokenRefused):
    """The stored refresh token was not sent, because the identity provider refused it before.

    `refused_at` is when that refusal came. Sending the token again earns the same
    refusal, so only a login fixes it.
    """

    def __init__(self, error, description, refused_at, login_command=''):
        self.error = error
        self.description = description
        self.status = 0
        self.refused_at = refused_at
        self.login_command = login_command
        fix = f' Run `{login_command}`.' if login_command else ' Log in again.'
        LoginError.__init__(
            self,
            f'the identity provider refused this refresh token at {refused_at.astimezone().isoformat(timespec="seconds")}'
            f' with {error}, so it was not sent again.{fix}',
        )


class RefreshProcessFailed(LoginError):
    """The refresh process ended without a token or a typed failure, so whether the refresh reached the provider is unknown.

    Running the command again reads whatever that process stored.
    """


class LoginAbandoned(LoginError):
    """The device code expired or was denied before anything approved it."""


class NotLoggedIn(LoginError):
    """Neither store holds a token for this client. A state, not a fault.

    `keyring_reason` is set when the keyring failed rather than came back empty.
    "Not logged in" and "your keychain is locked" need different fixes.
    """

    def __init__(self, client_id, keyring_reason='', login_command=''):
        self.client_id = client_id
        self.keyring_reason = keyring_reason
        detail = f' ({keyring_reason})' if keyring_reason else ''
        fix = f' Run `{login_command}`.' if login_command else ''
        super().__init__(f'not logged in as {client_id}{detail}.{fix}')


class KeyringRefused(LoginError):
    """A keyring this host demonstrably has would not take the token, or would not forget it."""


class StoreFailed(LoginError):
    """The token file could not be read or written, or a refreshed token could not be kept.

    `token` is the refreshed token that could not be kept, so this process can still use it.
    """

    def __init__(self, message, token=None):
        self.token = token
        super().__init__(message)


class ServiceRefused(LoginError):
    """The provider refused a service client. Its secret or its registration fixes it, never a login."""


class ServiceUnscoped(LoginError):
    """A service client running a command that names no scope for it to request."""


class TokenCommandFailed(LoginError):
    """The config file's token_command printed no token. Whatever it talks to fixes it, never a login."""
