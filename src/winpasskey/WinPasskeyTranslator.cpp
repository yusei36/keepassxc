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

#include "WinPasskeyTranslator.h"

#include "browser/BrowserMessageBuilder.h"
#include "browser/BrowserPasskeys.h"

#include <QJsonArray>

namespace
{
    // CTAP requests carry no timeout (the OS owns it via CancelOperation); back the confirm dialog's
    // countdown with a sane default so it doesn't reject immediately on a zero timeout.
    constexpr int c_defaultTimeoutMs = 120000;

    QByteArray rawHash(DWORD cb, PBYTE pb)
    {
        if (!pb || cb == 0) {
            return {};
        }
        return QByteArray(reinterpret_cast<const char*>(pb), static_cast<int>(cb));
    }

    QString fromWide(PCWSTR str)
    {
        return str ? QString::fromWCharArray(str) : QString();
    }

    QString base64UrlFromBytes(DWORD cb, PBYTE pb)
    {
        if (!pb || cb == 0) {
            return {};
        }
        return browserMessageBuilder()->getBase64FromArray(
            QByteArray(reinterpret_cast<const char*>(pb), static_cast<int>(cb)));
    }

    // Map a CTAP transport bitmask to the KeePassXC allowCredentials "transports" array.
    QJsonArray transportsToJson(DWORD transports)
    {
        QJsonArray result;
        if (transports & WEBAUTHN_CTAP_TRANSPORT_USB) {
            result.append(QString(WEBAUTHN_CTAP_TRANSPORT_USB_STRING));
        }
        if (transports & WEBAUTHN_CTAP_TRANSPORT_NFC) {
            result.append(QString(WEBAUTHN_CTAP_TRANSPORT_NFC_STRING));
        }
        if (transports & WEBAUTHN_CTAP_TRANSPORT_INTERNAL) {
            result.append(QString(WEBAUTHN_CTAP_TRANSPORT_INTERNAL_STRING));
        }
        return result;
    }

    QJsonArray credentialListToJson(const WEBAUTHN_CREDENTIAL_LIST& list)
    {
        QJsonArray credentials;
        for (DWORD i = 0; i < list.cCredentials; ++i) {
            const auto* cred = list.ppCredentials[i];
            if (!cred) {
                continue;
            }
            QJsonObject credential;
            credential["type"] = QString(BrowserPasskeys::PUBLIC_KEY);
            credential["id"] = base64UrlFromBytes(cred->cbId, cred->pbId);
            credential["transports"] = transportsToJson(cred->dwTransports);
            credentials.append(credential);
        }
        return credentials;
    }
} // namespace

namespace WinPasskeyTranslator
{
    QByteArray clientDataHash(PCWEBAUTHN_CTAPCBOR_MAKE_CREDENTIAL_REQUEST request)
    {
        return request ? rawHash(request->cbClientDataHash, request->pbClientDataHash) : QByteArray();
    }

    QByteArray clientDataHash(PCWEBAUTHN_CTAPCBOR_GET_ASSERTION_REQUEST request)
    {
        return request ? rawHash(request->cbClientDataHash, request->pbClientDataHash) : QByteArray();
    }

    QString rpName(PCWEBAUTHN_CTAPCBOR_MAKE_CREDENTIAL_REQUEST request)
    {
        if (!request || !request->pRpInformation) {
            return {};
        }
        return fromWide(request->pRpInformation->pwszName);
    }

    // Produces the already-transformed credentialCreationOptions shape that
    // BrowserPasskeys::buildRegisterPublicKeyCredentialFromHash consumes directly (no clientDataJSON).
    QJsonObject makeCredentialRequestToOptions(PCWEBAUTHN_CTAPCBOR_MAKE_CREDENTIAL_REQUEST request)
    {
        if (!request || !request->pRpInformation || !request->pUserInformation) {
            return {};
        }

        // RP id: prefer the structured RP information; fall back to the raw UTF-8 bytes.
        QString rpId = fromWide(request->pRpInformation->pwszId);
        if (rpId.isEmpty() && request->pbRpId && request->cbRpId > 0) {
            rpId = QString::fromUtf8(reinterpret_cast<const char*>(request->pbRpId), static_cast<int>(request->cbRpId));
        }
        if (rpId.isEmpty()) {
            return {};
        }

        // Supported algorithms, filtered to those KeePassXC implements (ES256, RS256, EdDSA).
        QJsonArray pubKeyCredParams;
        const auto& params = request->WebAuthNCredentialParameters;
        for (DWORD i = 0; i < params.cCredentialParameters; ++i) {
            const auto alg = params.pCredentialParameters[i].lAlg;
            if (alg == WebAuthnAlgorithms::ES256 || alg == WebAuthnAlgorithms::RS256
                || alg == WebAuthnAlgorithms::EDDSA) {
                QJsonObject param;
                param["type"] = QString(BrowserPasskeys::PUBLIC_KEY);
                param["alg"] = static_cast<int>(alg);
                pubKeyCredParams.append(param);
            }
        }
        if (pubKeyCredParams.isEmpty()) {
            return {};
        }

        QJsonObject user;
        user["id"] = base64UrlFromBytes(request->pUserInformation->cbId, request->pUserInformation->pbId);
        user["name"] = fromWide(request->pUserInformation->pwszName);
        user["displayName"] = fromWide(request->pUserInformation->pwszDisplayName);

        // The OS performs user verification, so userVerification/userPresence are satisfied.
        QJsonObject options;
        options["attestation"] = QString(BrowserPasskeys::PASSKEYS_ATTESTATION_NONE);
        options["authenticatorAttachment"] = QString(BrowserPasskeys::ATTACHMENT_PLATFORM);
        options["clientExtensionResults"] = QJsonObject();
        options["credTypesAndPubKeyAlgs"] = pubKeyCredParams;
        options["excludeCredentials"] = credentialListToJson(request->CredentialList);
        options["extensions"] = QString();
        options["residentKey"] = true;
        options["rp"] = QJsonObject({{"id", rpId}, {"name", fromWide(request->pRpInformation->pwszName)}});
        options["timeout"] = c_defaultTimeoutMs;
        options["user"] = user;
        options["userPresence"] = true;
        options["userVerification"] = true;

        return options;
    }

    // Produces the assertionOptions shape that BrowserService::showPasskeysAuthenticationPromptForHash
    // and BrowserPasskeys::buildGetPublicKeyCredentialFromHash consume (no clientDataJson).
    QJsonObject getAssertionRequestToOptions(PCWEBAUTHN_CTAPCBOR_GET_ASSERTION_REQUEST request)
    {
        if (!request) {
            return {};
        }

        QString rpId = fromWide(request->pwszRpId);
        if (rpId.isEmpty() && request->pbRpId && request->cbRpId > 0) {
            rpId = QString::fromUtf8(reinterpret_cast<const char*>(request->pbRpId), static_cast<int>(request->cbRpId));
        }
        if (rpId.isEmpty()) {
            return {};
        }

        QJsonObject options;
        options["allowCredentials"] = credentialListToJson(request->CredentialList);
        options["clientExtensionResults"] = QJsonObject();
        options["extensions"] = QString();
        options["rpId"] = rpId;
        options["timeout"] = c_defaultTimeoutMs;
        options["userPresence"] = true;
        options["userVerification"] = true;

        return options;
    }
} // namespace WinPasskeyTranslator
