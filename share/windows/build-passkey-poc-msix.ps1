# PoC helper: package the built KeePassXC into a signed MSIX that registers the native Windows
# passkey provider COM server, then (optionally) install it. Developer-only; not wired into CPack.
#
# Windows requires the passkey plugin authenticator COM server to live in a signed MSIX, otherwise
# WebAuthNPluginAddAuthenticator fails with hr=0x8009000F. This script:
#   1. lays out the build output + AppxManifest.xml into a staging dir,
#   2. runs windeployqt to bring in the Qt runtime,
#   3. packs it with makeappx,
#   4. creates/uses a self-signed dev cert (CN must match the manifest Publisher),
#   5. signs the package with signtool,
#   6. optionally trusts the cert and installs the package.
#
# Prerequisites: Windows SDK (makeappx.exe, signtool.exe), Qt (windeployqt.exe), an elevated shell
# for cert trust + Add-AppxPackage. Run from a VS Developer PowerShell so the SDK tools are on PATH.
#
# Example:
#   ./build-passkey-poc-msix.ps1 -BuildDir E:\Repos\keepassxc\out\build\x64-Debug\src `
#       -QtBin D:\Qt\6.8.0\msvc2022_64\bin -Install

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string] $BuildDir,   # dir containing the built KeePassXC.exe
    [Parameter(Mandatory = $true)] [string] $QtBin,      # Qt bin dir (for windeployqt)
    [string] $Staging = (Join-Path $env:TEMP "kpxc-passkey-msix"),
    [string] $Manifest = (Join-Path $PSScriptRoot "AppxManifest.xml"),
    [string] $CertSubject = "CN=KeePassXC PoC Dev",       # MUST match manifest Publisher
    [switch] $Install
)

$ErrorActionPreference = "Stop"

function Require-Tool($name) {
    $cmd = Get-Command $name -ErrorAction SilentlyContinue
    if (-not $cmd) { throw "$name not found on PATH. Run from a Visual Studio Developer PowerShell." }
    return $cmd.Source
}

$makeappx = Require-Tool makeappx.exe
$signtool = Require-Tool signtool.exe
$windeployqt = Join-Path $QtBin "windeployqt.exe"
if (-not (Test-Path $windeployqt)) { throw "windeployqt.exe not found in $QtBin" }

$exe = Join-Path $BuildDir "KeePassXC.exe"
if (-not (Test-Path $exe)) { throw "KeePassXC.exe not found in $BuildDir (build the KeePassXC target first)" }

Write-Host "Staging package layout in $Staging"
if (Test-Path $Staging) { Remove-Item $Staging -Recurse -Force }
New-Item -ItemType Directory -Path $Staging -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $Staging "Assets") -Force | Out-Null

# Copy the already-deployed runtime from the build directory (KeePassXC.exe, the Qt + vcpkg DLLs,
# and the Qt plugin subfolders platforms/styles/imageformats/tls/... that CMake's post-build
# windeployqt produced). This is more reliable than re-running windeployqt against a bare exe, which
# under-deploys for Debug builds (e.g. it missed Qt6Svgd.dll). Build artifacts are filtered out.
Write-Host "Copying runtime from $BuildDir"
$excludeExt = @(".lib", ".exp", ".ilk", ".pdb", ".h", ".cmake", ".txt")
$excludeDir = @("CMakeFiles", "post_install") # build scaffolding + autogen dirs (handled below)
Get-ChildItem $BuildDir -File | Where-Object {
    $excludeExt -notcontains $_.Extension
} | ForEach-Object { Copy-Item $_.FullName (Join-Path $Staging $_.Name) }

# Qt runtime plugin folders and translations live in subdirectories next to the exe.
Get-ChildItem $BuildDir -Directory | Where-Object {
    $excludeDir -notcontains $_.Name -and $_.Name -notmatch "_autogen$"
} | ForEach-Object {
    # Only copy dirs that actually contain runtime artifacts (DLLs or .qm), to skip CMake target dirs.
    $hasRuntime = Get-ChildItem $_.FullName -Recurse -Include *.dll, *.qm -File -ErrorAction SilentlyContinue |
        Select-Object -First 1
    if ($hasRuntime) {
        Copy-Item $_.FullName (Join-Path $Staging $_.Name) -Recurse
    }
}

# Stage the manifest, bumping the 4th version component each run so reinstalls are always treated as
# an upgrade (avoids 0x80073CFB "same identity, different content"). Monotonic-ish: minutes since
# 2026-01-01, which fits the 16-bit MSIX revision field for years.
$revision = [int](((Get-Date) - [datetime]'2026-01-01').TotalMinutes) % 65535
$manifestXml = Get-Content $Manifest -Raw
$manifestXml = $manifestXml -replace 'Version="1\.0\.0\.0"', "Version=`"1.0.0.$revision`""
Set-Content -Path (Join-Path $Staging "AppxManifest.xml") -Value $manifestXml -Encoding UTF8
Write-Host "Package version: 1.0.0.$revision"

# Minimal placeholder assets referenced by the manifest. Replace with real KeePassXC logos for a
# polished package; MSIX requires the files to exist.
$icon = Join-Path $PSScriptRoot "keepassxc.ico"
foreach ($asset in @("StoreLogo.png","Square150x150Logo.png","Square44x44Logo.png","Wide310x150Logo.png","SplashScreen.png")) {
    $dest = Join-Path $Staging (Join-Path "Assets" $asset)
    # Reuse the ico as a stand-in; a real build should ship proper PNG assets.
    Copy-Item $icon $dest -ErrorAction SilentlyContinue
}

$msix = Join-Path $env:TEMP "KeePassXC-PasskeyPoC.msix"
Write-Host "Packing $msix"
& $makeappx pack /d $Staging /p $msix /overwrite | Out-Null

# Self-signed dev cert whose subject matches the manifest Publisher.
$cert = Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Subject -eq $CertSubject } | Select-Object -First 1
if (-not $cert) {
    Write-Host "Creating self-signed cert $CertSubject"
    $cert = New-SelfSignedCertificate -Type Custom -Subject $CertSubject `
        -KeyUsage DigitalSignature -FriendlyName "KeePassXC Passkey PoC" `
        -CertStoreLocation Cert:\CurrentUser\My `
        -TextExtension @("2.5.29.37={text}1.3.6.1.5.5.7.3.3", "2.5.29.19={text}")
}

Write-Host "Signing $msix"
& $signtool sign /fd SHA256 /sha1 $cert.Thumbprint $msix

Write-Host "Package ready: $msix"

if ($Install) {
    Write-Host "Trusting cert and installing (requires elevation)"
    $cerPath = Join-Path $env:TEMP "KeePassXC-PasskeyPoC.cer"
    Export-Certificate -Cert $cert -FilePath $cerPath | Out-Null
    Import-Certificate -FilePath $cerPath -CertStoreLocation Cert:\LocalMachine\TrustedPeople | Out-Null
    Add-AppxPackage -Path $msix
    Write-Host "Installed. Launch KeePassXC from the Start menu (packaged), open a database, then check"
    Write-Host "Settings > Accounts > Passkeys for the KeePassXC provider."
}
