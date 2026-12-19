# GPG signing

Sign with an OpenPGP key backed by a Turnkey wallet account. The private key
stays in Turnkey's secure enclaves. Use a dedicated wallet with no funds for
Git signing keys.

Follow [authentication](./authentication.md) first.

```bash
# Create a wallet to hold the signing key, if you don't have one.
tk wallet create --input-json '{"walletName": "gpg", "accounts": []}'

# Create and register a signing key under that wallet, keeping its fingerprint.
# Rerunning with a user ID the wallet already holds registers that key.
FINGERPRINT=$(tk gpg keys create --wallet-id WALLET_ID --user-id "Your Name <you@example.com>" \
  --message-format json | jq -r .fingerprint)

# Import the public key into your local GnuPG keyring and trust it.
tk gpg keys export | gpg --import
echo "$FINGERPRINT:6:" | gpg --import-ownertrust

# Sign a file, or stdin.
tk gpg sign --file ./release.tar.gz --output ./release.tar.gz.asc
echo hello | tk gpg sign
```

A key's `address` in the `keys create`, `keys add`, and `keys list --wallet-id`
records is its public key; a signing policy names it as `wallet_account.address`
to cover that key alone, where `wallet.id` would cover every key in the
wallet. To sign commits with this key, see
[Git signing](./git-signing.md#gpg-signing).

## GitHub

```bash
# Print the public key to paste at GitHub Settings, SSH and GPG keys, New GPG key.
tk gpg keys export --key FINGERPRINT

# Or let the GitHub CLI upload it; granting the scopes opens a browser device flow.
gh auth refresh -s write:gpg_key,user:email
tk gpg keys export --key FINGERPRINT > ./signing-key.asc
gh gpg-key add ./signing-key.asc --title tk-signing

# Compare each key's user ID with the emails GitHub has verified on your account.
tk gpg keys list
gh api user/emails --jq '.[] | select(.verified) | .email'
```

GitHub marks a commit Verified only when its committer email appears in the
key's user ID and is a verified email on the GitHub account; commits pushed
earlier turn Verified once both hold. Add a missing email under GitHub
Settings, Emails, and open the confirmation link GitHub sends; a key whose
user ID lacks the email needs a new key created with that email in its
`--user-id`.

## Key management

```bash
tk gpg keys list
tk gpg keys list --wallet-id WALLET_ID
tk gpg keys add --wallet-id WALLET_ID --key FINGERPRINT
tk gpg keys export --key FINGERPRINT
# Forget the key. The wallet account stays.
tk gpg keys remove --key FINGERPRINT
```

Keys are registered in the profile registry under `HOME` (see
[authentication](./authentication.md)), shared by every profile there; each
entry names its organization, and signing picks a credential for that
organization. On a `HOME` that already holds the key, `keys add` rewrites its
entry.

```bash
# Choose a credential when several profiles can access the key's organization.
export TK_PROFILE=agent

# Name the GnuPG binary used for verification if gpg isn't on PATH.
export TK_GPG_PROGRAM=/path/to/gpg
```

## GPG agent

```bash
# Serve one registered key from the side that holds the Turnkey credential.
tk gpg agent serve --key FINGERPRINT \
  --socket /run/tk-gpg-agent/agent.sock --socket-mode 660

# On the credential-free side, point tk at the mounted socket.
export TK_GPG_AGENT_SOCK=/run/tk-gpg-agent/agent.sock

# Verify locally with GnuPG.
gpg --verify release.tar.gz.asc release.tar.gz
```

## Skills

- [deploying-signing-broker](../skills/deploying-signing-broker/SKILL.md): isolate the signing credential and session provisioner in separate containers.
- [signing-git-commits](../skills/signing-git-commits/SKILL.md): creating, registering, and using the key for commits as a non-root agent.
- [sidecar-patterns](../skills/sidecar-patterns/SKILL.md): where the broker runs beside the renewal loop and hands its socket to the agent.
