# Authentication

`tk` authenticates with a Turnkey API key stored in a named profile.

```bash
# Create a profile with a fresh credential, then register the printed public
# key with Turnkey.
tk profile create --profile-name admin --organization-id ORG_UUID

# Create one with a post-quantum ML-DSA-44 credential instead. Register the
# printed publicKey; keyId is the SHA-256 of that key.
tk profile create --profile-name admin --organization-id ORG_UUID --algorithm ml-dsa-44

# Verify the credential with Turnkey and select the profile.
tk login --profile-name admin

# Check the selection.
tk auth status
tk whoami
```

Several profiles can share one machine:

```bash
tk profile list
tk profile show --profile-name agent
tk profile use --profile-name agent
tk --profile agent whoami
export TK_PROFILE=agent

# Change a profile's organization, API endpoint, or credential file.
tk profile set --profile-name agent --organization-id OTHER_ORG_UUID
tk profile set --profile-name agent --api-key-file ~/.config/turnkey/tk/api-keys/02….json

# Forget a profile and its stored credential.
tk profile delete --profile-name agent
tk auth logout
```

The registry lives at `~/.config/turnkey/tk.config.toml` and every profile's
credential under `~/.config/turnkey/tk/api-keys/`: `--api-key-file` copies the
given file there and never modifies or deletes it. `profile set` and `profile
delete` remove the stored credential they replace unless another profile uses
it, so keep the original file to switch back. A credential file's `curve`
is `p256` or `ml-dsa-44`; the API spellings `API_KEY_CURVE_P256` and
`API_KEY_CURVE_ML_DSA_44` are also accepted. `publicKey` in command records is
the key to register: a compressed P256 key, or the full 2,624-character
ML-DSA-44 public key. `keyId` is that key's SHA-256 and is omitted for P256.
The credential file stores the same value as `public_key`.

## CI

Skip the registry and pass the credential through the environment:

```bash
export TURNKEY_ORGANIZATION_ID=ORG_UUID
export TURNKEY_API_PUBLIC_KEY=API_PUBLIC_KEY
export TURNKEY_API_PRIVATE_KEY=API_PRIVATE_KEY
export TURNKEY_API_BASE_URL="https://api.turnkey.com" # optional
tk whoami
```

The curve is read from the public key's length: a 66-character compressed
P256 key, a 130-character uncompressed P256 key, or a 2,624-character
ML-DSA-44 key. `--profile` or `TK_PROFILE` wins
over the environment bundle, which wins over the active profile. Credential
secrets are never accepted as arguments.

## Skills

- [bootstrapping-organization](../skills/bootstrapping-organization/SKILL.md): the root profile and tags an organization needs before its first agent.
- [managing-identities](../skills/managing-identities/SKILL.md): creating users and rotating the credentials profiles hold.
- [provisioning-agent-identity](../skills/provisioning-agent-identity/SKILL.md): generating the agent's credential with `profile create` on its own host and proving the identity with `whoami`.
- [revoking-agent-keys](../skills/revoking-agent-keys/SKILL.md): the revoker host's own credential and the `whoami` failure that proves a deleted key is dead.
- [provisioning-session-agent](../skills/provisioning-session-agent/SKILL.md): the agent profile that session keys are activated into and the `whoami` check after each renewal.
- [sidecar-patterns](../skills/sidecar-patterns/SKILL.md): confirming a renewed key with `whoami` as the agent and pinning `HOME` and `TK_PROFILE` for every process that runs `tk`.
