# winpasskey PoC — session handoff (2026-07-19)

## Where we are (2026-07-19, later session)

**BOTH FLOWS END-TO-END WORK**: registration AND authentication against webauthn.io (Vivaldi).
Verified log: `credentialSync: addCredentials count=15 hr=0x00000000` →
`GetAssertion: encode hr=0x00000000 authDataBytes=37 sigBytes=71 respBytes=196` → site accepts.

### Authentication fixes landed (build 1.0.0.25298)
1. **Cache sync only ran on databaseUnlocked/Locked** — a passkey saved via MakeCredential was
   never pushed to the Windows autofill cache until a lock/unlock cycle, so create→authenticate in
   one session could not work. Now `Provider::syncCredentials()` is a public slot (reachable via
   `Provider::instance()`) and MakeCredential queues it (Qt::QueuedConnection) after returning the
   COM response.
2. `assertion.dwVersion` was `WEBAUTHN_ASSERTION_VERSION_1` → must be
   `WEBAUTHN_ASSERTION_CURRENT_VERSION` (6) — same versioning bug class as MakeCredential's
   attestation fix.
3. `lUserSelected = 1` now set; `pUserInformation` only attached when userHandle is non-empty
   (both mirror KeePassPasskey `EncodeAssertion`).
4. Full diagnostics: `credentialSync:` lines (per-entry rpId/user/byte sizes + add/remove HRESULTs)
   and `GetAssertion:` lines (decode/prompt/encode).

## Next: write a proper upstreaming plan (NOT started — inputs collected below)

The PoC proves the approach; the next step is a real implementation plan for KeePassXC proper.
Do not start the plan without accounting for these moving parts (verified 2026-07-19):

- **Upstream issue for this feature: keepassxreboot/keepassxc#11661** ("Register as a 3rd-party
  passkey store on Windows"). Our (yusei36) comment there lays out the delivery options — A: COM server
  inside the KeePassXC MSIX (feature limited to MSIX installs), B: separate COM-server MSIX + IPC
  to a normally-installed KeePassXC, C: extend the browser protocol so KeePassPasskey fronts
  KeePassXC — recommending A. This PoC validates Option A end to end. Related: MSIX packaging
  ticket #2367. droidmonkey has said (repeatedly, latest 2025) they had not started this.
- **Linux third-party passkey provider draft**: linux-credentials/credentialsd#26, linked into
  #11661 by Leseratte10 with an explicit "consider this before designing the Windows one". Plan
  implication: the KeePassXC-facing surface (BrowserService/PasskeyUtils hash-based entry points,
  credential enumeration for the OS cache) should be a platform-neutral "OS passkey provider"
  layer with the Windows COM/MSIX part as one backend, so a future credentialsd (D-Bus) backend
  and Apple backend can reuse it.
- **macOS AutoFill PR: keepassxreboot/keepassxc#13051** (fberlakovich, open) — native
  ASCredentialProvider app extension + XPC bridge; main app pushes its credential store to the
  OS-facing component on unlock/lock/modify (same shape as our cache sync). Passwords only so
  far, but passkeys on Apple platforms (iOS/macOS) use that same ASCredentialProvider API family,
  so structure/naming should be coordinated with it rather than inventing a parallel scheme.
- **PRF is actively being implemented by a maintainer**: varjolintu, issue #13039 — working as of
  2026-07-18, Bitwarden/posteo.de/Confer.to confirmed, "time for cleanup, then the actual PR".
  Also #11920 (PRF for database encryption). Implications: (a) expect imminent churn in
  BrowserPasskeys/BrowserService — keep our backend diffs minimal and rebase after the PRF PR
  lands; (b) our getInfo blob advertises prf/hmac-secret that we don't implement — once upstream
  PRF lands, route the CTAP hmac-secret/prf extension through it (the decoded request already
  carries pHmacSaltExtension / pbHmacSecretSaltValues).
- **Our branch is stale**: 25 commits behind keepassxreboot/develop as of 2026-07-19 (upstream
  HEAD 6a534f38), and all winpasskey work is *uncommitted working-tree changes* on yusei36's fork.
  Before planning/PR: commit to a feature branch, rebase onto fresh develop (ideally after the
  PRF PR merges), and split the backend refactor (hash-aware overloads in
  BrowserPasskeys/BrowserService/PasskeyUtils) from the new winpasskey subsystem for reviewability.

### Remaining known-deferred items (see README for the full list)
- Request-signature verification (op-signing key from AddAuthenticator response is unused).
- Windows Hello UV via WebAuthNPluginPerformUserVerification (we rely on our own dialog).
- CancelOperation → close the in-flight dialog for the matching transactionId.
- Diff-based cache sync (currently clear+re-add all); sync on entry edits/deletes outside the
  passkey flows (currently only unlock/lock/MakeCredential).
- Extensions (prf/hmac-secret advertised in getInfo but not implemented in responses).

## Historical: state before authentication worked

Registration worked; authentication did not. Root causes found (see fixes above): cache never
synced after registration, wrong assertion struct version, missing userSelected flag.

### Registration fixes landed this session (in order they were found)
1. `pwszPluginRpId` was null → `NTE_INVALID_PARAMETER`. Set `c_pluginRpId = L"keepassxc.org"`.
2. `WITH_XC_WINPASSKEY` was a PRIVATE compile def but `MainWindow` has an `#ifdef`'d member → ODR
   class-layout mismatch, `/RTC1` "stack around 'mainWindow' corrupted" at exit. Made it PUBLIC
   (`src/CMakeLists.txt`).
3. COM `MakeCredential` is delivered on the GUI (STA) thread; `runOnGuiThread` did a
   `BlockingQueuedConnection` onto that same thread → deadlock/hang. Now runs op directly when
   already on the service thread (`WinPasskeyAuthenticator.cpp`).
4. Windows launches the exe with `-PluginActivated`/`-Embedding`; QCommandLineParser choked. `main()`
   strips those switches under `WITH_XC_WINPASSKEY` before parsing.
5. Confirm dialog auto-rejected instantly because CTAP requests carry no timeout → dialog countdown
   `timeout/1000 = 0`. Translator now sets `timeout = 120000` on both make/get options.
6. `start()`/`AddAuthenticator` was called every launch → `NTE_EXISTS` (0x8009000F) after first
   success, and the old code revoked the class object on failure, so no running instance served the
   request (Windows cold-launched new instances). Now `start()` checks `GetAuthenticatorState` first
   and skips re-adding; `stop()` no longer unregisters (OS registration is persistent).
7. `MakeCredential` was sending the BARE 37-byte authData (`flags=0x1d`, AT clear) — the browser
   path's top-level `authenticatorData` field has NO attested credential data. Factored
   `buildAttestedAuthenticatorData()` out of `buildAttestationObject()` in BrowserPasskeys, exposed
   it on the register response as `attestedAuthenticatorData`, and the authenticator now uses that.
   Also set `dwVersion = WEBAUTHN_CREDENTIAL_ATTESTATION_CURRENT_VERSION` and pass only
   formatType + authData (matches KeePassPasskey `EncodeAttestation`).

### Current package
`%TEMP%\KeePassXC-PasskeyPoC.msix` = version 1.0.0.25298 (registration+authentication working).
Install: elevated `Add-AppxPackage -Path "$env:TEMP\KeePassXC-PasskeyPoC.msix" -ForceUpdateFromAnyVersion`.

## (historical) The 0x80090027 blocker

**FIXED** (2026-07-19): the authenticator registers and can be enabled in Windows Settings →
Accounts → Passkeys.

Root cause: `pwszPluginRpId` was `nullptr`. Despite the v1 header comment saying "Optional",
Windows rejects registration with NTE_INVALID_PARAMETER when it is null (same issue was hit early
in KeePassPasskey). Fix: pass a real RP ID — `c_pluginRpId = L"keepassxc.org"`. Found by diffing
against the working KeePassPasskey plugin (`E:\Repos\KeePassPasskey\...\PluginRegistration.cs`,
which sets `pwszPluginRpId = "keepasspasskey.github.io"`).

Ruled out along the way: the CBOR getInfo blob (decoded, fully valid) and API versioning — the v2
API (`WebAuthNPluginAddAuthenticator2`, finalized upstream `ef82c15`, KB5089573) also returns
0x80090027 with a null rpId, and v1 works fine with it set, so the plain v1 call stays. The
vendored header was synced to upstream's finalized naming (`EXPERIMENTAL_` prefixes removed).

Next: the "Test once registration works" flow below — packaged KeePassXC + open DB, then
webauthn.io create + authenticate round-trip.

## Original blocker report (2026-06-01, superseded)

The native Windows passkey provider PoC is **fully implemented and builds/links**; the MSIX
**packages, signs, installs, and launches**. All 24 passkey unit tests pass. We are blocked on **one
runtime call**: registering the authenticator with Windows fails.

### The blocker
`WebAuthNPluginAddAuthenticator` returns **`hr=0x80090027` = `NTE_INVALID_PARAMETER`**.

Diagnostic log at `%TEMP%\KeePassXC-winpasskey.log` (written by `winPasskeyLog()`), latest run:
```
GetCurrentPackageFullName rc=122 (packaged=yes)
webauthn.dll loaded; all plugin symbols resolved: yes
CoRegisterClassObject hr=0x00000000
WebAuthNPluginAddAuthenticator hr=0x80090027 (infoBytes=106)
start(): addAuthenticator failed
```
So everything up to and including `CoRegisterClassObject` (S_OK) works. Windows rejects a parameter
in the `WEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_OPTIONS` struct.

### Ruled out
- Not the MSIX/COM-server gate (`0x8009000F`) — we're well past that.
- Not symbol resolution (all `WebAuthNPlugin*`/`Decode*`/`Encode*` resolve from `webauthn.dll`).
- Not the logos — adding valid base64 SVG light/dark logos did **not** change the result.

## Prime suspect: the CBOR authenticatorGetInfo blob

`WinPasskeyProvider.cpp::buildAuthenticatorInfo()` builds `pbAuthenticatorInfo` (106 bytes) by
string-splicing the Microsoft sample's hex with KeePassXC's AAGUID:
```
part1 = "A60182684649444F5F325F30684649444F5F325F310282637072666B686D61632D7365637265740350"
        + AAGUID-hex (KeePassXC: FDB141B25D84443E8A354698C205A502, uppercased) +
part2 = "04A362726BF5627570F5627576F5098168696E7465726E616C0A81A263616C672664747970656A7075626C69632D6B6579"
```
This decodes (per the sample's comment) to the CTAP `authenticatorGetInfo` map:
`{1:["FIDO_2_0","FIDO_2_1"], 2:["prf","hmac-secret"], 3:h'<aaguid>', 4:{"rk":true,"up":true,"uv":true},
9:["internal"], 10:[{"alg":-7,"type":"public-key"}]}`

NTE_INVALID_PARAMETER on AddAuthenticator very commonly means this blob is malformed or contains
something this Windows build won't accept. **This is the first thing to attack next session.**

### Concrete next steps (in order)
1. **Validate the CBOR blob actually decodes** to well-formed CTAP getInfo. Decode the full 106-byte
   hex (part1 + `FDB141B25D84443E8A354698C205A502` + part2) with a CBOR tool (e.g. cbor.me) and
   confirm the map is structurally valid and the byte-string length for field 3 (AAGUID) is exactly
   16. The leading `0350` before the AAGUID means "field key 3, byte string of length 0x10=16" —
   verify the spliced AAGUID is exactly 32 hex chars (it is: FDB141B25D84443E8A354698C205A502). If the
   map header `A6` (6 pairs) doesn't match the actual pairs after edits, that alone causes the error.
2. **Try the sample's blob verbatim** (with the *sample's* AAGUID `E11D220FA27947E5BB7F5856C8ABCAD9`,
   not KeePassXC's) to isolate whether the AAGUID splice is the problem vs. something else in the
   options. If the verbatim sample blob registers, the splicing is at fault.
3. **Check `pwszPluginRpId`**: we pass `nullptr`. The header says it's "Optional. Required for a
   nested WebAuthN call originating from a plugin." Some Windows builds may require non-null. Try
   setting it to a real value.
4. **Re-verify struct field order/layout.** We use aggregate init of
   `WEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_OPTIONS` (because `rclsid` is a `REFCLSID` reference member).
   Field order is: name, rclsid, pluginRpId, lightLogo, darkLogo, cbInfo, pbInfo, cSupportedRpIds,
   ppwszSupportedRpIds. Confirm against the vendored header
   `src/thirdparty/webauthn/webauthnplugin.h` (lines ~48-73) that nothing shifted.
5. **Build a minimal repro** outside KeePassXC if needed: a tiny console exe (packaged) that only
   calls AddAuthenticator with various blobs, to iterate faster than the full app rebuild+repackage.
6. **Consider building the CBOR programmatically** instead of hardcoded hex — KeePassXC already has
   `BrowserCbor` (`src/browser/BrowserCbor.{h,cpp}`); a small dedicated encoder for the getInfo map
   would be auditable and less error-prone than the spliced hex.

## Build / package / install / test loop (verified working)

All commands run from the **VS Developer environment** (cmake/ninja/makeappx/signtool aren't on the
normal PATH). cmake: `C:\Program Files\Microsoft Visual Studio\18\Community\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe`.
VsDevCmd: `C:\Program Files\Microsoft Visual Studio\18\Community\Common7\Tools\VsDevCmd.bat -arch=x64 -host_arch=x64`.

- **Build app:** target `KeePassXC` in build dir `E:\Repos\keepassxc\out\build\x64-Debug`.
- **Build+run tests:** target `testpasskeys`; run
  `E:\Repos\keepassxc\out\build\x64-Debug\tests\testpasskeys.exe` with
  `D:\Qt\6.8.0\msvc2022_64\bin` on PATH and `QT_QPA_PLATFORM=offscreen` (else exit 53 = missing DLLs).
- **Package+sign MSIX:** `share/windows/build-passkey-poc-msix.ps1` — MUST pass `-Manifest` explicitly
  (the `$PSScriptRoot` default breaks under `cmd /c` nesting):
  ```
  build-passkey-poc-msix.ps1 -BuildDir E:\Repos\keepassxc\out\build\x64-Debug\src `
      -QtBin D:\Qt\6.8.0\msvc2022_64\bin -Manifest E:\Repos\keepassxc\share\windows\AppxManifest.xml
  ```
  The script now: copies the *full runtime* from the build dir (windeployqt under-deploys Debug —
  was missing Qt6Svgd.dll), bumps the manifest version's 4th component each run (minutes since
  2026-01-01) so reinstalls are upgrades, makes a self-signed cert `CN=KeePassXC PoC Dev`, signs.
  Output: `%TEMP%\KeePassXC-PasskeyPoC.msix`.
- **Install (USER, must be elevated PowerShell):**
  `Add-AppxPackage -Path "$env:TEMP\KeePassXC-PasskeyPoC.msix" -ForceUpdateFromAnyVersion`
  Cert is already trusted in LocalMachine\TrustedPeople from earlier (re-run with `-Install` from an
  elevated VS Dev PowerShell if a fresh machine). Claude's PowerShell tool is **non-elevated and
  non-interactive** — it CANNOT trust certs or Add-AppxPackage; the USER must run install steps.
- **Read diagnostics:** `Get-Content "$env:TEMP\KeePassXC-winpasskey.log" -Tail 8` (file is appended
  across runs; fully quit KeePassXC incl. tray icon before relaunch).
- **Test once registration works:** packaged KeePassXC → open DB → check Windows
  *Settings → Accounts → Passkeys* for "KeePassXC"; then webauthn.io create+authenticate.

## Gotchas already hit and fixed (don't re-discover)
- MSIX `Resource Language="x-generate"` → install error `0x80070057`; must be a concrete lang
  (`en-us`). Fixed in `AppxManifest.xml`.
- windeployqt against the bare exe under-deploys Debug (missing Qt6Svgd.dll etc.); script now copies
  the build dir's already-deployed runtime + Qt plugin folders instead.
- `0x80073CFB` on reinstall (same version, different content) → script now bumps version per build.
- `IID_IPluginAuthenticator` is declared in the vendored header but not defined (no `_i.c`); we use
  `__uuidof(IPluginAuthenticator)` in QueryInterface instead.
- `WinPasskeyProvider.h` must stay free of `<windows.h>` (it leaks the `MessageBox` macro that
  clobbers KeePassXC's `MessageBox` class in MainWindow.cpp); Windows types live only in the .cpp,
  the COM-registration cookie is stored as `quint32` and cast to `DWORD` at the call.

## Key references
- Vendored MIT headers: `src/thirdparty/webauthn/` (`webauthnplugin.h` has the AddAuthenticator
  struct + CTAP decode/encode; `pluginauthenticator.h` has the IPluginAuthenticator interface).
  Upstream: github.com/microsoft/webauthn @ 273689d.
- MS C++ sample (canonical): `E:\Repos\Windows-classic-samples\Samples\PasskeyManager\cpp` —
  `PluginManagement\PluginRegistrationManager.cpp` (the AddAuthenticator + blob),
  `PluginAuthenticator\PluginAuthenticatorImpl.cpp` (the COM methods).
- KeePass2 reference plugin: `E:\Repos\KeePassPasskey`.
- Full implementation overview + PoC shortcuts: `src/winpasskey/README.md`.

## What's done (recap)
Hash-aware backend overloads (BrowserPasskeys/BrowserService/PasskeyUtils) + unit test; the
`src/winpasskey/` subsystem (Api loader, Translator, Authenticator COM class+factory, Provider with
diagnostics); MainWindow wiring under `WITH_XC_WINPASSKEY`; vendored headers; AppxManifest + packaging
script; README. CLSID `{6f9e3a4c-1d2b-4e7a-9c83-5b2f1a0d7e64}` must stay in sync between
`WinPasskeyAuthenticator.cpp` and `AppxManifest.xml`. All deferred shortcuts (request-sig verify,
Windows Hello UV, cache diffing, extensions, CancelOperation) are listed in README.
