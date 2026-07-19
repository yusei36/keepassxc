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

#ifndef KEEPASSXC_WINPASSKEYTRANSLATOR_H
#define KEEPASSXC_WINPASSKEYTRANSLATOR_H

#include "WinPasskeyApi.h"

#include <QByteArray>
#include <QJsonObject>

// Translates between the Windows Plugin Authenticator's decoded CTAP CBOR request structs and the
// WebAuthn-JSON shapes consumed by KeePassXC's existing passkey backend (BrowserPasskeysClient /
// BrowserService). The OS only supplies a clientDataHash (never the challenge/origin), so each
// converted options object is paired with that raw hash for the hash-aware backend entry points.
namespace WinPasskeyTranslator
{
    // CredentialCreationOptions-equivalent JSON for BrowserService::showPasskeysRegisterPromptForHash.
    // Mirrors the fields BrowserPasskeys::buildRegisterPublicKeyCredential reads, but carries no
    // clientDataJSON (the OS owns it). Returns an empty object on unsupported/invalid input.
    QJsonObject makeCredentialRequestToOptions(PCWEBAUTHN_CTAPCBOR_MAKE_CREDENTIAL_REQUEST request);

    // AssertionOptions-equivalent JSON for BrowserService::showPasskeysAuthenticationPromptForHash.
    QJsonObject getAssertionRequestToOptions(PCWEBAUTHN_CTAPCBOR_GET_ASSERTION_REQUEST request);

    // Extract the OS-provided clientDataHash from either request type.
    QByteArray clientDataHash(PCWEBAUTHN_CTAPCBOR_MAKE_CREDENTIAL_REQUEST request);
    QByteArray clientDataHash(PCWEBAUTHN_CTAPCBOR_GET_ASSERTION_REQUEST request);

    // The RP name to title a newly created entry (UTF-16 -> QString), or empty if absent.
    QString rpName(PCWEBAUTHN_CTAPCBOR_MAKE_CREDENTIAL_REQUEST request);
} // namespace WinPasskeyTranslator

#endif // KEEPASSXC_WINPASSKEYTRANSLATOR_H
