# Native Windows passkey provider (proof of concept)

This subsystem lets KeePassXC act as a **native Windows passkey provider**: it implements the
Windows *Plugin Authenticator* COM contract (`IPluginAuthenticator`) so that the OS WebAuthn UI —
used by any browser or app, not just the KeePassXC browser extension — can create and use passkeys
stored in a KeePassXC database.

It is a **proof of concept**. It demonstrates the end-to-end path and reuses KeePassXC's existing
passkey backend, but deliberately omits production concerns (see *Shortcuts and limitations*).

## Why this is the way it is

### MSIX is mandatory
Windows only loads a passkey plugin authenticator whose COM server is declared in an
`appxmanifest.xml` inside a **signed MSIX package**. From an unpackaged process,
`WebAuthNPluginAddAuthenticator` fails with `hr=0x8009000F`. There is no unpackaged path. The PoC is
therefore only active when KeePassXC runs from an installed MSIX (`Provider::isAvailable()` returns
false otherwise). See `../../share/windows/AppxManifest.xml` and
`../../share/windows/build-passkey-poc-msix.ps1`.

### The data-contract mismatch (clientDataHash vs clientDataJSON)
KeePassXC's browser passkey path builds `clientDataJSON` itself from the plaintext `challenge` and
`origin`, then hashes it internally when signing. The Windows Plugin API hands the provider **only a
pre-computed `clientDataHash`** — the challenge/origin are consumed by the OS and never reach us, and
the relying party verifies against *Windows'* clientDataJSON. We therefore cannot reconstruct or
re-build the clientDataJSON.

The backend was extended with **additive, hash-aware overloads** that sign a supplied hash directly
and do not emit a clientDataJSON, leaving the browser path byte-for-byte unchanged:
- `BrowserPasskeys::buildSignatureFromHash(authData, clientDataHash, pem)` — the original
  `buildSignature(authData, clientData, pem)` now hashes and delegates to it.
- `BrowserPasskeys::buildGetPublicKeyCredentialFromHash(...)` and
  `buildRegisterPublicKeyCredentialFromHash(...)`.
- `BrowserService::showPasskeysAuthenticationPromptForHash(...)` /
  `showPasskeysRegisterPromptForHash(...)`.
- `PasskeyUtils::checkCredentialCreationOptions(..., requireClientData=false)` for the register path.

### Credential cache sync is required for login, not just nicety
Windows only routes a `GetAssertion` to a provider if the OS autofill cache already advertises a
matching credential for that relying party. With an empty cache, KeePassXC is never offered for
sign-in. The provider therefore syncs the cache from the open database via
`BrowserService::getAllPasskeyCredentials()` (a new enumeration that walks the open DB for entries
with `KPEX_PASSKEY_*` attributes) and `WebAuthNPluginAuthenticatorAddCredentials` /
`...RemoveAllCredentials`, driven by the `databaseUnlocked` / `databaseLocked` signals.

### SDK headers and runtime loading
The stable, unprefixed Plugin Authenticator API (`WebAuthNPluginAddAuthenticator`,
`IPluginAuthenticator`, the CTAP `WebAuthNDecode*/Encode*` helpers) is exported by the system
`webauthn.dll`, but the installed Windows SDK headers (10.0.22621/26100/28000) only declare these
under `EXPERIMENTAL_` names. We therefore:
- **vendor** the official Microsoft headers (MIT) from github.com/microsoft/webauthn into
  `src/thirdparty/webauthn/` (`webauthn.h`, `webauthnplugin.h`, `pluginauthenticator.h`), which
  declare the stable API; and
- **resolve every plugin entry point at runtime** via `LoadLibrary`/`GetProcAddress`
  (`WinPasskeyApi.cpp`), because no shipping `webauthn.lib` import library exports the stable
  symbols. `WinPasskeyApi::instance().loaded` reflects whether the OS provides the feature.

## Files
- `WinPasskeyApi.{h,cpp}` — runtime loader; resolves the webauthn.dll plugin entry points into a
  cached function-pointer table.
- `WinPasskeyTranslator.{h,cpp}` — converts the OS's decoded CTAP CBOR request structs into the
  WebAuthn-JSON shapes the KeePassXC backend consumes, and extracts the `clientDataHash`.
- `WinPasskeyAuthenticator.{h,cpp}` — the `IPluginAuthenticator` COM class + its `IClassFactory`.
  Decodes the request, marshals onto the Qt GUI thread, calls the hash-aware backend, re-encodes the
  CTAP response.
- `WinPasskeyProvider.{h,cpp}` — lifecycle: `CoRegisterClassObject`, `WebAuthNPluginAddAuthenticator`
  / `...RemoveAuthenticator`, and OS autofill cache sync. Wired into `MainWindow` (startup/shutdown +
  unlock/lock signals), only when `WITH_XC_WINPASSKEY` is defined (Windows + Windows SDK + browser
  feature).

## Threading
`IPluginAuthenticator` methods are invoked by Windows on a COM thread. The KeePassXC backend, the
approval dialog, and database access are all Qt-GUI-thread-only. Each COM method therefore marshals
onto the GUI thread and blocks for the result via
`QMetaObject::invokeMethod(browserService(), ..., Qt::BlockingQueuedConnection)`.

## Shortcuts and limitations (PoC)

These are intentional scope cuts. A production implementation must revisit them.

1. **Request-signature verification is skipped.** `WebAuthNPluginAddAuthenticator` returns an
   operation-signing public key the OS uses to sign each plugin request
   (`WEBAUTHN_PLUGIN_OPERATION_REQUEST.pbRequestSignature`). The PoC frees that response without
   storing the key and never verifies `pbRequestSignature`, so it cannot confirm a request genuinely
   originated from the Windows WebAuthn stack. Production must persist the op-signing key and verify
   every request (see the Microsoft sample's `VerifySignatureHelper`).
2. **No Windows Hello user verification.** The PoC relies solely on KeePassXC's own approval dialog
   and an unlocked database; it does not call `WebAuthNPluginPerformUserVerification`. The
   authenticatorGetInfo advertises `uv`, but UV is effectively the KeePassXC dialog, not a Hello
   gesture bound to the transaction.
3. **Credential cache sync is clear-then-add-all**, not a diff. On unlock/lock the provider calls
   `RemoveAllCredentials` then `AddCredentials` for the whole open database. Functionally correct but
   not efficient; a diff against `GetAllCredentials` is the production approach.
4. **`CancelOperation` is a no-op.** Cancellation is left to the approval dialog's own
   timeout/user action; the in-flight GUI dialog is not signalled to close by transaction id.
5. **`GetLockStatus` is approximate.** It reports *unlocked* iff the open database currently exposes
   any passkey credentials, rather than tracking true vault lock state.
6. **Algorithms limited to ES256, RS256, EdDSA** — whatever KeePassXC's Botan backend already
   supports. Unsupported `pubKeyCredParams` are filtered out; if none remain, the request is rejected.
7. **No extensions** (hmac-secret/PRF, credProtect, largeBlob, credBlob, minPinLength). The CTAP
   request's extension fields are ignored and no extension outputs are produced.
8. **Single open database only.** Lookups and enumeration operate on the currently selected/open
   database via direct access (not the browser-key-scoped multi-DB search the extension uses).
9. **Packaging is manual and developer-grade.** `AppxManifest.xml` + `build-passkey-poc-msix.ps1`
   produce a self-signed MSIX for local testing. There is no CPack `MSIX` generator integration and
   no production code-signing wiring (though `cmake/WindowsCodesign.cmake.in` already matches
   `.msix`). Placeholder logo assets are used.
10. **CLSID is fixed for the PoC** (`{6f9e3a4c-1d2b-4e7a-9c83-5b2f1a0d7e64}`) and must stay in sync
    between `WinPasskeyAuthenticator.cpp` and `AppxManifest.xml`.
11. **Privacy/lock semantics need review.** Advertising credentials to the OS autofill cache exposes
    relying-party and username metadata to Windows while a database is unlocked. The PoC removes them
    on lock, but the trust boundary should be confirmed with maintainers.

## How to test
1. Build the `KeePassXC` target (Windows, with the Windows SDK present so `WINSDK`/`winpasskey` is
   enabled).
2. Package + sign + install with `share/windows/build-passkey-poc-msix.ps1 -Install` from a VS
   Developer PowerShell.
3. Launch the packaged KeePassXC, open a database. Registration calls
   `WebAuthNPluginAddAuthenticator`; on success KeePassXC appears under
   *Settings → Accounts → Passkeys*.
4. On webauthn.io (Edge/Chrome) create a passkey, choose KeePassXC, approve in the KeePassXC dialog —
   a new `KPEX_PASSKEY_*` entry is written and the cache updates.
5. Sign in with that passkey; KeePassXC's dialog appears and the assertion must verify on the RP
   (this proves the clientDataHash seam). Locking the database removes the credentials from the cache.
