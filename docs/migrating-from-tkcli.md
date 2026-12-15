# Migrating from tkcli

`tk` replaces the Go `turnkey` CLI (tkcli). This page maps each tkcli command
and flag to its `tk` equivalent.

## Keys

```bash
# Generate a new key, register it as authentication describes, then delete the tkcli key from Turnkey.
tk profile create --profile-name admin --organization-id ORG_UUID
```

`tk` never reads tkcli's key store. Create a new key rather than copying a
tkcli key, which would keep whatever exposure it had under tkcli; see
[authentication](./authentication.md).

## Commands

| tkcli | tk |
|---|---|
| `generate api-key` | `tk profile create`, or `tk api-key generate` for a bare credential file |
| `generate encryption-key`, `encrypt`, `decrypt` | none: export and import encrypt and decrypt in-process |
| `activities list`, `activities get` | `tk activity list`, `tk activity get` |
| `wallets create`, `wallets list` | `tk wallet create`, `tk wallet list` |
| `wallets export` | `tk wallet export` |
| `wallets init-import`, `wallets import` | `tk wallet import` |
| `wallets accounts create`, `wallets accounts list` | `tk wallet account create`, `tk wallet account list` |
| `wallets accounts export` | `tk wallet account export` |
| `private-keys create`, `private-keys list` | `tk private-key create`, `tk private-key list` |
| `private-keys export` | `tk private-key export` |
| `private-keys init-import`, `private-keys import` | `tk private-key import` |
| `raw sign` | `tk sign payload` |
| `ethereum transaction` | `tk sign transaction` |
| `request` | `tk request`; `--no-post` is `--stamp-only` |
| `organizations create` | `tk organization create` |
| `curves list`, `address-formats list`, `transaction-types list` | none: pass the API's enum names, such as `CURVE_SECP256K1` |
| `version` | `tk --version` |

| tkcli flag | tk |
|---|---|
| `--key-name`, `-k` | `--profile` or `TK_PROFILE` |
| `--organization` | `--organization-id`, or the profile's organization |
| `--host` | `--api-base-url` |
| `--output` | `--message-format`; there is no YAML, so pipe JSON through `yq` |
| `--keys-folder`, `--encryption-keys-folder` | none: credentials live under `~/.config/turnkey/tk/` |
| `--user` on export and import | none: the user comes from the credential |
| `--solana-address` | none: `--key-format solana` derives the public half from the key |

Each tkcli export or import sequence is one `tk` command that takes IDs or
addresses rather than names; see [resources](./resources.md#export-and-import).
