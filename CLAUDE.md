# pyclilogin — Claude Code instructions

A public Python library, not a CLI. There is no entry point; it ships to PyPI
and is imported by Python product CLIs, each the command-line client of one web
API.

Its users are strangers, who know it only through what it ships. Treat the
public API, the README and the docstrings as the product. A change that suits
one known consumer is not right for that reason alone.

It is the Python sibling of goclilogin, and keeps its contract: the config
file's three keys, the keychain fallback and its refusal, the serialized
refresh, the client-credentials source and the token command. A Go CLI and a
Python CLI pointed at one API must log in, store and refresh the same way. A
behavior changed here is checked against goclilogin first.

## Layout

| Path | Holds |
| --- | --- |
| `errors.py` | `LoginError` and every typed failure under it |
| `deployment.py` | The config file: `load_deployment`, `deployment_for_login` with RFC 9728 discovery, `Deployment.save`, `write_deployment` |
| `provider.py` | Discovery, the device grant, refresh and client credentials over `httpx2`, and `Token` |
| `store.py` | `TokenStore` over the keyring and the mode-600 file, the keyring diagnosis, `AbsentKeyring`, and which stores a refresh process can rebuild |
| `refresh_process.py` | The refresh run in a process of its own: the caller's side, and the detach and refresh roles that `python -P -m` starts |
| `refusal_record.py` | The record of a refresh token refused with `invalid_grant`, beside the refresh lock |
| `atomic_write.py` | `replace`: the one atomic write, through a staging file and a rename, that the token file and the config file both use |
| `session.py` | The refresh lock, `refresh_stored_token`, `TokenSource`, `ServiceTokenSource`, `CommandTokenSource` |
| `product.py` | `Product`: one CLI's name, keyring service and secret variable, building the rest |
| `typercmd.py` | The typer `auth` commands. The only module importing typer |
| `testing.py` | `MemoryKeyring`, for a consumer's tests |

## Constraints that must not regress

- **The refresh holds a machine-wide lock and re-reads the store after taking
  it.** Both halves are load-bearing. The lock alone still lets a waiter replay
  its own stale token once it gets in, and the re-read alone races.
  `test_with_the_lock_one_process_refreshes_and_the_rest_use_its_token` runs
  eight processes against a provider that revokes on replay.
- **Every lock failure degrades to an unlocked refresh, never to an error.** The
  race costs one login. Blocking on a wedged holder costs the CLI.
  `LOCK_WAIT_SECONDS` outlasts a healthy holder's two requests and keyring
  write, so only a wedged holder trips it.
- **The refresh process finishes every refresh, whatever happens to its
  caller.** It starts in a new session from a detach process and ignores
  termination signals. Both cases of
  `test_a_caller_killed_mid_refresh_leaves_the_rotated_token_stored` must keep
  passing. Its in-caller control proves the test still kills a caller
  mid-refresh.
- **The refresh process writes `ready` before it sends anything.** Without
  `ready`, the caller may refresh in its own process. After `ready`, it never
  does, because a request may have left.
- **The refresh stays in the caller where only the caller holds the store or
  the provider.** `can_rebuild` decides it. For a keyring store,
  `keyring_is_shared` answers no under pytest, with the `keyring` module's
  functions patched, or with a `MemoryKeyring` as the process keyring. So a
  consumer's test never reaches the real keychain.
  `test_a_keyring_stand_in_keeps_the_refresh_in_the_caller` pins the first two.
- **Only `invalid_grant` is recorded as a refusal.** The record's file name and
  fields stay goclilogin's, so each library reads the other's record.
- **The keyring downgrade stays visible, and a keyring that refuses is not one
  that is absent.** `save` returns the backend it used, and refuses where
  `diagnose` attributes the failure to a keyring that exists. A plaintext copy
  written beside a locked keychain outlives the lock. `delete` clears both
  stores.
- **A refusal is not an outage.** `TokenRefused` is a 400 or 401 with an OAuth
  error, and only a login fixes it. Every other failure is
  `ProviderUnreachable`, so a 502 from a proxy never sends anyone to log in.
- **The config file is the one source for `api`, `issuer` and `client_id`.**
  Nothing reads an environment variable for them and nothing is compiled in.
  Login fills only what the file lacks, never rewrites a value, and never writes
  through a symlink.
- **A token goes only to an API naming the file's issuer.** An `--api`
  differing from the file's is checked against its RFC 9728 metadata first.
- **Every HTTP request goes through `provider.http_client`.** It sets the
  timeout, the user agent and the refusal to follow a redirect once, so no
  call site builds an `httpx2.Client` of its own. A `Provider` given a client
  uses that one instead, which is how a test hands it a mock transport.
- **The core reads three environment variables, and none of them names an
  installation.** `deployment.py` reads `XDG_CONFIG_HOME` to find the config
  file. `product.py` reads `XDG_STATE_HOME` for the state directory, and the
  service secret. `ServiceTokenSource` takes the secret as an argument.
- **typer stays confined to `typercmd.py`,** installed through the `typer`
  extra, so a CLI on argparse or click never installs it. CI imports every
  other module with no extras installed.
- **The floor is Python 3.11**, which `tomllib` and `enum.StrEnum` need. CI
  tests it.
- **Errors are typed.** A new failure gets a class in `errors.py` under
  `LoginError`, and its message names what fixes it.

## Why the command layer ships here when goclilogin's does not

goclilogin ships no command layer, because its Go consumers' `auth` commands had
already diverged before the core was extracted. The Python commands had one
copy when this package was cut, so shipping them keeps a second CLI from
starting a divergent copy. `add_auth_commands` takes what differs between CLIs
as arguments: the `Product`, the root `--api` reader and the group's help panel.
The group's name is the product's `auth_group`, the one name `login_command`
builds from.
