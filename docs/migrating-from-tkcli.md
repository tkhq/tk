# Migrating from tkcli

`tk` replaces the Go `turnkey` CLI ([tkcli](https://github.com/tkhq/tkcli)).
To install `tk`, see [Getting started](../README.md#getting-started) or
[Manual installation](../README.md#manual-installation).

`tk` never reads tkcli's key store. Follow
[authentication](./authentication.md) to generate, register, and verify
a fresh credential before retiring your tkcli key.

## Commands

| tkcli | tk |
|---|---|
| `generate api-key` | [`tk profile create`](./commands.md#tk-profile-create), or [`tk api-key generate`](./commands.md#tk-api-key-generate) for a bare credential file |
| `generate encryption-key`, `encrypt`, `decrypt` | [Export and import](./resources.md#export-and-import) handle encryption and decryption locally |
| `activities list`, `activities get` | [`tk activity list`](./commands.md#tk-activity-list), [`tk activity get`](./commands.md#tk-activity-get) |
| `wallets create`, `wallets list` | [`tk wallet create`](./commands.md#tk-wallet-create), [`tk wallet list`](./commands.md#tk-wallet-list) |
| `wallets export` | [`tk wallet export`](./commands.md#tk-wallet-export) |
| `wallets init-import`, `wallets import` | [`tk wallet import`](./commands.md#tk-wallet-import) |
| `wallets accounts create`, `wallets accounts list` | [`tk wallet account create`](./commands.md#tk-wallet-account-create), [`tk wallet account list`](./commands.md#tk-wallet-account-list) |
| `wallets accounts export` | [`tk wallet account export`](./commands.md#tk-wallet-account-export) |
| `private-keys create`, `private-keys list` | [`tk private-key create`](./commands.md#tk-private-key-create), [`tk private-key list`](./commands.md#tk-private-key-list) |
| `private-keys export` | [`tk private-key export`](./commands.md#tk-private-key-export) |
| `private-keys init-import`, `private-keys import` | [`tk private-key import`](./commands.md#tk-private-key-import) |
| `raw sign` | [`tk sign payload`](./commands.md#tk-sign-payload) |
| `ethereum transaction` | [`tk sign transaction`](./commands.md#tk-sign-transaction) |
| `request` | [`tk request`](./commands.md#tk-request), with `--stamp-only` for `--no-post` |
| `organizations create` | [`tk organization create`](./commands.md#tk-organization-create) |
| `curves list`, `address-formats list`, `transaction-types list` | none: pass the API's enum names, such as `CURVE_SECP256K1` |
| `version` | `tk --version` |

| tkcli flag | tk |
|---|---|
| `--key-name`, `-k` | `--profile` or `TK_PROFILE` |
| `--organization` | `--organization-id`, or the profile's organization |
| `--host api.turnkey.com` | `--api-base-url https://api.turnkey.com` |
| `--output`, `-o` | `tk` defaults to human output. Use `--message-format json` for scripts that expect tkcli's default JSON output. For YAML, pipe JSON through `yq`. |
| `--keys-folder`, `-d` | See [authentication](./authentication.md) for credential storage. |
| `--encryption-keys-folder`, `--encryption-key-name` | No equivalent. `tk` handles encryption internally. |
| `--user` on import | `tk` uses the authenticated user. |
| `--solana-address` | `--key-format solana` derives the public key automatically. |

Exports take IDs or account addresses. Imports take a name.
See [export and import](./resources.md#export-and-import) and
[global options](./commands.md#global-options).
