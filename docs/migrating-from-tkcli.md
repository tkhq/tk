# Migrating from tkcli

`tk` replaces the Go `turnkey` CLI (tkcli). This page maps each tkcli command
to its `tk` equivalent and moves an existing tkcli API key into a profile.

## Keys

> [!WARNING]
> **Create a new key rather than copying a tkcli key.** A copied key keeps
> whatever exposure it had under tkcli, and its private key sits in both
> tkcli's files and `tk`'s credential file until you delete tkcli's. Copy a key
> with `--from-tkcli` only at your own risk.

```bash
# Recommended: generate a new key, register it as authentication describes, then delete the tkcli key from Turnkey.
tk profile create --profile-name admin --organization-id ORG_UUID
# At your own risk, copy a tkcli key instead; pass what you passed to tkcli's -k.
tk profile create --profile-name admin --from-tkcli default
tk profile create --profile-name ci --from-tkcli ./keys/ci.private
tk login --profile-name admin
```

A name resolves under `$XDG_CONFIG_HOME/turnkey/keys/`, or
`~/.config/turnkey/keys/` when that is unset, and anything containing `/` is a
path, as in tkcli's
[key store](https://github.com/tkhq/go-sdk/blob/v0.17.0/pkg/store/local/local.go#L263-L283).
The key is checked against its `.public` file, the organization comes from its
`.meta` file, and tkcli's files are never modified, so both CLIs work until the
key is deleted from Turnkey. Only P-256 keys carry over; for a `secp256k1` or
`ed25519` key, create a new one with `tk profile create` as in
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

| tkcli global flag | tk |
|---|---|
| `--key-name`, `-k` | `--profile` or `TK_PROFILE` |
| `--organization` | `--organization-id`, or the profile's organization |
| `--host` | `--api-base-url` |
| `--output` | `--message-format`; there is no YAML, so pipe JSON through `yq` |
| `--keys-folder`, `--encryption-keys-folder` | none: credentials live under `~/.config/turnkey/tk/` |

## Export and import

tkcli exported in three steps: generate an encryption key, export a bundle to
a file, and decrypt it. Import took four: init-import, encrypt with
`--key-format`, import the bundle, and pass `--user` throughout. `tk` does
each in one command:

```bash
tk wallet export --id WALLET_ID --out ./mnemonic.txt
tk private-key export --id PRIVATE_KEY_ID --key-format solana
tk wallet import --name restored --from-file ./mnemonic.txt
```

`tk` encrypts to a one-time key that is never written to disk unless the
activity goes `pending`, verifies the enclave signature before decrypting,
and takes the user from the credential. tkcli's `--solana-address` is not
needed: `--key-format solana` derives the public half from the key. Exports
take IDs or addresses, not names; find an ID with `list`. See
[resources](./resources.md#export-and-import).
