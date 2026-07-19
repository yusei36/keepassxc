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

#include "WinPasskeyProvider.h"
#include "WinPasskeyAuthenticator.h"

#include "browser/BrowserMessageBuilder.h"
#include "browser/BrowserPasskeys.h"
#include "browser/BrowserService.h"

#include <QVector>
#include <appmodel.h>

namespace
{
    constexpr wchar_t c_authenticatorName[] = L"KeePassXC";
    constexpr wchar_t c_pluginRpId[] = L"keepassxc.org";

    // Base64-encoded SVG 1.1 logos for the Windows passkey UI. WebAuthNPluginAddAuthenticator
    // validates these and rejects the registration with NTE_INVALID_PARAMETER (0x80090027) if they
    // are missing/empty, so a real (if minimal) logo is required, not nullptr. This is a plain
    // KeePassXC-blue rounded square with a white key glyph; replace with the official asset later.
    // SVG source: <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48" width="48" height="48">
    //   <rect width="48" height="48" rx="8" fill="#2C5378"/>
    //   <circle cx="19" cy="20" r="7" fill="none" stroke="#fff" stroke-width="3"/>
    //   <path d="M22 24 L33 35 M30 32 L33 29 M27 35 L30 38" stroke="#fff" stroke-width="3"
    //         fill="none" stroke-linecap="round"/></svg>
    const wchar_t c_logoSvgBase64[] =
        L"PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCA0OCA0OCIgd2lkdGg9IjQ4IiBoZWlnaHQ9"
        L"IjQ4Ij48cmVjdCB3aWR0aD0iNDgiIGhlaWdodD0iNDgiIHJ4PSI4IiBmaWxsPSIjMkM1Mzc4Ii8+PGNpcmNsZSBjeD0iMTkiIGN5PSIy"
        L"MCIgcj0iNyIgZmlsbD0ibm9uZSIgc3Ryb2tlPSIjZmZmIiBzdHJva2Utd2lkdGg9IjMiLz48cGF0aCBkPSJNMjIgMjQgTDMzIDM1IE0z"
        L"MCAzMiBMMzMgMjkgTTI3IDM1IEwzMCAzOCIgc3Ryb2tlPSIjZmZmIiBzdHJva2Utd2lkdGg9IjMiIGZpbGw9Im5vbmUiIHN0cm9rZS1s"
        L"aW5lY2FwPSJyb3VuZCIvPjwvc3ZnPg==";

    // CTAP authenticatorGetInfo, CBOR-encoded, advertising FIDO_2_0/2_1, rk/up/uv, internal transport,
    // and ES256 (-7). The 16-byte AAGUID in the middle is KeePassXC's, matching BrowserPasskeys::AAGUID.
    // Layout mirrors the Microsoft sample's blob: <part1> <aaguid hex> <part2>.
    QByteArray buildAuthenticatorInfo()
    {
        const QString part1 = "A60182684649444F5F325F30684649444F5F325F310282637072666B686D61632D7365637265740350";
        const QString part2 =
            "04A362726BF5627570F5627576F5098168696E7465726E616C0A81A263616C672664747970656A7075626C69632D6B6579";
        const QString aaguid = QString(BrowserPasskeys::AAGUID).toUpper();
        return QByteArray::fromHex((part1 + aaguid + part2).toUtf8());
    }

    bool isPackagedProcess()
    {
        UINT32 length = 0;
        const LONG rc = ::GetCurrentPackageFullName(&length, nullptr);
        // ERROR_INSUFFICIENT_BUFFER => packaged (a name exists); APPMODEL_ERROR_NO_PACKAGE => not.
        winPasskeyLog(QStringLiteral("GetCurrentPackageFullName rc=%1 (packaged=%2)")
                          .arg(rc)
                          .arg(rc == ERROR_INSUFFICIENT_BUFFER ? QStringLiteral("yes") : QStringLiteral("no")));
        return rc == ERROR_INSUFFICIENT_BUFFER;
    }
} // namespace

namespace WinPasskey
{
    namespace
    {
        Provider* s_instance = nullptr;
    }

    Provider::Provider(QObject* parent)
        : QObject(parent)
    {
        s_instance = this;
    }

    Provider::~Provider()
    {
        stop();
        if (s_instance == this) {
            s_instance = nullptr;
        }
    }

    bool Provider::isAvailable()
    {
        return isPackagedProcess() && WinPasskeyApi::instance().loaded;
    }

    Provider* Provider::instance()
    {
        return s_instance;
    }

    bool Provider::start()
    {
        if (m_started) {
            return true;
        }
        if (!isAvailable()) {
            winPasskeyLog(QStringLiteral("start(): provider not available, aborting"));
            return false;
        }
        if (!registerClassObject()) {
            winPasskeyLog(QStringLiteral("start(): registerClassObject failed"));
            return false;
        }
        if (!addAuthenticator()) {
            winPasskeyLog(QStringLiteral("start(): addAuthenticator failed"));
            revokeClassObject();
            return false;
        }
        m_started = true;
        winPasskeyLog(QStringLiteral("start(): provider registered successfully"));
        return true;
    }

    void Provider::stop()
    {
        if (!m_started) {
            return;
        }
        // OS registration persists across runs; only the class object is per-process
        revokeClassObject();
        m_started = false;
    }

    bool Provider::registerClassObject()
    {
        auto* factory = new (std::nothrow) AuthenticatorFactory();
        if (!factory) {
            return false;
        }
        DWORD cookie = 0;
        const HRESULT hr = ::CoRegisterClassObject(CLSID_KeePassXCPasskeyAuthenticator,
                                                   static_cast<IClassFactory*>(factory),
                                                   CLSCTX_LOCAL_SERVER,
                                                   REGCLS_MULTIPLEUSE,
                                                   &cookie);
        factory->Release();
        winPasskeyLog(QStringLiteral("CoRegisterClassObject hr=0x%1").arg(static_cast<quint32>(hr), 8, 16, QChar('0')));
        if (FAILED(hr)) {
            return false;
        }
        m_classRegistration = static_cast<quint32>(cookie);
        return true;
    }

    void Provider::revokeClassObject()
    {
        if (m_classRegistration != 0) {
            ::CoRevokeClassObject(static_cast<DWORD>(m_classRegistration));
            m_classRegistration = 0;
        }
    }

    bool Provider::addAuthenticator()
    {
        const auto& api = WinPasskeyApi::instance();

        AUTHENTICATOR_STATE state = AuthenticatorState_Disabled;
        HRESULT hr = api.getAuthenticatorState(CLSID_KeePassXCPasskeyAuthenticator, &state);
        winPasskeyLog(QStringLiteral("WebAuthNPluginGetAuthenticatorState hr=0x%1 state=%2")
                          .arg(static_cast<quint32>(hr), 8, 16, QChar('0'))
                          .arg(state));
        if (SUCCEEDED(hr)) {
            return true; // already registered
        }

        const auto authenticatorInfo = buildAuthenticatorInfo();

        // rclsid is a REFCLSID (const reference) member, so it must be bound via aggregate
        // initialization rather than assigned after the fact.
        WEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_OPTIONS options = {
            c_authenticatorName, // pwszAuthenticatorName
            CLSID_KeePassXCPasskeyAuthenticator, // rclsid
            c_pluginRpId, // pwszPluginRpId (registration fails with NTE_INVALID_PARAMETER if null)
            c_logoSvgBase64, // pwszLightThemeLogoSvg
            c_logoSvgBase64, // pwszDarkThemeLogoSvg
            static_cast<DWORD>(authenticatorInfo.size()), // cbAuthenticatorInfo
            reinterpret_cast<const BYTE*>(authenticatorInfo.constData()), // pbAuthenticatorInfo
            0, // cSupportedRpIds
            nullptr // ppwszSupportedRpIds
        };

        PWEBAUTHN_PLUGIN_ADD_AUTHENTICATOR_RESPONSE response = nullptr;
        hr = api.addAuthenticator(&options, &response);
        winPasskeyLog(QStringLiteral("WebAuthNPluginAddAuthenticator hr=0x%1 (infoBytes=%2, rpId set)")
                          .arg(static_cast<quint32>(hr), 8, 16, QChar('0'))
                          .arg(authenticatorInfo.size()));
        if (response) {
            // PoC skips request-signature verification, so the returned op-signing key is unused.
            api.freeAddAuthenticatorResponse(response);
        }
        return SUCCEEDED(hr) || hr == NTE_EXISTS;
    }

    void Provider::removeAuthenticator()
    {
        const auto& api = WinPasskeyApi::instance();
        if (api.removeAuthenticator) {
            api.removeAuthenticator(CLSID_KeePassXCPasskeyAuthenticator);
        }
    }

    void Provider::syncCredentials()
    {
        if (!m_started) {
            return;
        }
        const auto& api = WinPasskeyApi::instance();

        // Simplest correct sync for the PoC: clear, then advertise the whole open database. Diffing
        // against WebAuthNPluginAuthenticatorGetAllCredentials is a later optimization.
        HRESULT hr = api.removeAllCredentials(CLSID_KeePassXCPasskeyAuthenticator);
        winPasskeyLog(QStringLiteral("credentialSync: removeAllCredentials hr=0x%1")
                          .arg(static_cast<quint32>(hr), 8, 16, QChar('0')));

        const auto credentials = browserService()->getAllPasskeyCredentials();
        if (credentials.isEmpty()) {
            winPasskeyLog(QStringLiteral("credentialSync: no passkeys in open database(s), cache left empty"));
            return;
        }

        // Keep the converted byte/wide buffers alive for the duration of the API call.
        QVector<QByteArray> credIds;
        QVector<QByteArray> userIds;
        QVector<std::wstring> rpIds;
        QVector<std::wstring> userNames;
        credIds.reserve(credentials.size());
        userIds.reserve(credentials.size());
        rpIds.reserve(credentials.size());
        userNames.reserve(credentials.size());

        QVector<WEBAUTHN_PLUGIN_CREDENTIAL_DETAILS> details;
        details.reserve(credentials.size());

        for (const auto& cred : credentials) {
            credIds.append(browserMessageBuilder()->getArrayFromBase64(cred.credentialId));
            userIds.append(browserMessageBuilder()->getArrayFromBase64(cred.userHandle));
            rpIds.append(cred.rpId.toStdWString());
            userNames.append(cred.username.toStdWString());

            WEBAUTHN_PLUGIN_CREDENTIAL_DETAILS detail = {};
            detail.cbCredentialId = static_cast<DWORD>(credIds.last().size());
            detail.pbCredentialId = reinterpret_cast<const BYTE*>(credIds.last().constData());
            detail.pwszRpId = rpIds.last().c_str();
            detail.pwszRpName = rpIds.last().c_str();
            detail.cbUserId = static_cast<DWORD>(userIds.last().size());
            detail.pbUserId = reinterpret_cast<const BYTE*>(userIds.last().constData());
            detail.pwszUserName = userNames.last().c_str();
            detail.pwszUserDisplayName = userNames.last().c_str();
            details.append(detail);

            winPasskeyLog(QStringLiteral("credentialSync: entry rpId=%1 user=%2 credIdBytes=%3 userIdBytes=%4")
                              .arg(cred.rpId, cred.username)
                              .arg(credIds.last().size())
                              .arg(userIds.last().size()));
        }

        hr = api.addCredentials(
            CLSID_KeePassXCPasskeyAuthenticator, static_cast<DWORD>(details.size()), details.constData());
        winPasskeyLog(QStringLiteral("credentialSync: addCredentials count=%1 hr=0x%2")
                          .arg(details.size())
                          .arg(static_cast<quint32>(hr), 8, 16, QChar('0')));
    }

    void Provider::onDatabaseUnlocked(DatabaseWidget*)
    {
        syncCredentials();
    }

    void Provider::onDatabaseLocked(DatabaseWidget*)
    {
        // Re-sync to whatever remains open; if nothing is open this clears the cache entirely.
        syncCredentials();
    }
} // namespace WinPasskey
