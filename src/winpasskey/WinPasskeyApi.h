/*
 *  Copyright (C) 2026 KeePassXC Team <team@keepassxc.org>
 *
 *  This program is free software: you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation, either version 2 or (at your option)
 *  version 3 of the License.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

#ifndef KEEPASSXC_WINPASSKEYAPI_H
#define KEEPASSXC_WINPASSKEYAPI_H

// The Windows Plugin Authenticator API is declared in the official Microsoft headers vendored under
// src/thirdparty/webauthn (github.com/microsoft/webauthn, MIT). The stable, unprefixed symbols are
// exported by webauthn.dll at runtime, but no shipping webauthn.lib import library declares them, so
// every WebAuthNPlugin*/WebAuthNDecode*/WebAuthNEncode* entry point is resolved dynamically via
// GetProcAddress. This struct holds the resolved pointers; WinPasskeyApi::load() populates it.

#include <windows.h>

#include <pluginauthenticator.h>
#include <webauthn.h>
#include <webauthnplugin.h>

#include <QString>

namespace WinPasskeyApi
{
    // Function-pointer typedefs for the dynamically loaded webauthn.dll plugin entry points.
    using AddAuthenticator_t = HRESULT(WINAPI*)(PCWEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_OPTIONS,
                                                PWEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_RESPONSE*);
    using FreeAddAuthenticatorResponse_t = void(WINAPI*)(PWEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_RESPONSE);
    using RemoveAuthenticator_t = HRESULT(WINAPI*)(REFCLSID);
    using GetAuthenticatorState_t = HRESULT(WINAPI*)(REFCLSID, AUTHENTICATOR_STATE*);

    using AddCredentials_t = HRESULT(WINAPI*)(REFCLSID, DWORD, PCWEBAUTHN_PLUGIN_CREDENTIAL_DETAILS);
    using RemoveCredentials_t = HRESULT(WINAPI*)(REFCLSID, DWORD, PCWEBAUTHN_PLUGIN_CREDENTIAL_DETAILS);
    using RemoveAllCredentials_t = HRESULT(WINAPI*)(REFCLSID);
    using GetAllCredentials_t = HRESULT(WINAPI*)(REFCLSID, DWORD*, PWEBAUTHN_PLUGIN_CREDENTIAL_DETAILS*);
    using FreeCredentialDetailsArray_t = void(WINAPI*)(DWORD, PWEBAUTHN_PLUGIN_CREDENTIAL_DETAILS);

    using DecodeMakeCredentialRequest_t = HRESULT(WINAPI*)(DWORD,
                                                           const BYTE*,
                                                           PWEBAUTHN_CTAPCBOR_MAKE_CREDENTIAL_REQUEST*);
    using FreeDecodedMakeCredentialRequest_t = void(WINAPI*)(PWEBAUTHN_CTAPCBOR_MAKE_CREDENTIAL_REQUEST);
    using EncodeMakeCredentialResponse_t = HRESULT(WINAPI*)(PCWEBAUTHN_CREDENTIAL_ATTESTATION, DWORD*, BYTE**);
    using DecodeGetAssertionRequest_t = HRESULT(WINAPI*)(DWORD, const BYTE*, PWEBAUTHN_CTAPCBOR_GET_ASSERTION_REQUEST*);
    using FreeDecodedGetAssertionRequest_t = void(WINAPI*)(PWEBAUTHN_CTAPCBOR_GET_ASSERTION_REQUEST);
    using EncodeGetAssertionResponse_t = HRESULT(WINAPI*)(PCWEBAUTHN_CTAPCBOR_GET_ASSERTION_RESPONSE, DWORD*, BYTE**);

    struct Api
    {
        bool loaded = false;

        AddAuthenticator_t addAuthenticator = nullptr;
        FreeAddAuthenticatorResponse_t freeAddAuthenticatorResponse = nullptr;
        RemoveAuthenticator_t removeAuthenticator = nullptr;
        GetAuthenticatorState_t getAuthenticatorState = nullptr;

        AddCredentials_t addCredentials = nullptr;
        RemoveCredentials_t removeCredentials = nullptr;
        RemoveAllCredentials_t removeAllCredentials = nullptr;
        GetAllCredentials_t getAllCredentials = nullptr;
        FreeCredentialDetailsArray_t freeCredentialDetailsArray = nullptr;

        DecodeMakeCredentialRequest_t decodeMakeCredentialRequest = nullptr;
        FreeDecodedMakeCredentialRequest_t freeDecodedMakeCredentialRequest = nullptr;
        EncodeMakeCredentialResponse_t encodeMakeCredentialResponse = nullptr;
        DecodeGetAssertionRequest_t decodeGetAssertionRequest = nullptr;
        FreeDecodedGetAssertionRequest_t freeDecodedGetAssertionRequest = nullptr;
        EncodeGetAssertionResponse_t encodeGetAssertionResponse = nullptr;
    };

    // Resolves all entry points from webauthn.dll on first call and caches the result. Returns a
    // reference to the shared Api; check .loaded before use. The required exports only exist on
    // Windows 11 builds that ship the plugin authenticator feature.
    const Api& instance();
} // namespace WinPasskeyApi

// PoC diagnostics: append a line to a log file (KeePassXC-winpasskey.log in the temp dir) and to
// qWarning. The packaged app has no console, so this file is how we observe provider registration.
void winPasskeyLog(const QString& message);

#endif // KEEPASSXC_WINPASSKEYAPI_H
