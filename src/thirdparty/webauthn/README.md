# Vendored Microsoft WebAuthn / Plugin Authenticator headers

These headers are copied verbatim from the official Microsoft WebAuthn API repository:

- Source: https://github.com/microsoft/webauthn
- Upstream commit: `ef82c15` ("Finalized new APIs", 2026-06-18 — removed the `EXPERIMENTAL_`
  prefixes from the `*2` plugin APIs; available on OS builds 26200.8524 / 26100.8524+, KB5089573)
- License: MIT (see `LICENSE`)

Files:
- `webauthn.h` — base WebAuthn API types.
- `webauthnplugin.h` — Plugin Authenticator registration + credential cache + CTAP CBOR
  decode/encode helpers.
- `pluginauthenticator.h` — the `IPluginAuthenticator` COM interface and operation request/response
  structs.

## Why vendored

The native Windows passkey provider (`src/winpasskey`) targets the **stable, unprefixed** Plugin
Authenticator API (`WebAuthNPluginAddAuthenticator`, `IPluginAuthenticator`, etc.), which the system
`webauthn.dll` exports. The Windows SDK versions installed on current build machines
(10.0.22621/26100/28000) only declare this API under `EXPERIMENTAL_` names, so the stable
declarations are taken from these upstream headers instead. The functions themselves are resolved at
runtime via `GetProcAddress` (see `src/winpasskey/WinPasskeyApi.cpp`), so no `webauthn.lib` import is
required.

Update these files by re-copying from the upstream repository and bumping the commit hash above.
