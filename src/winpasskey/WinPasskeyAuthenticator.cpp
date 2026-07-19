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

#include "WinPasskeyAuthenticator.h"
#include "WinPasskeyProvider.h"
#include "WinPasskeyTranslator.h"

#include "browser/BrowserMessageBuilder.h"
#include "browser/BrowserService.h"

#include <QJsonArray>
#include <QJsonObject>
#include <QMetaObject>
#include <QThread>

// {6f9e3a4c-1d2b-4e7a-9c83-5b2f1a0d7e64}
extern "C" const GUID CLSID_KeePassXCPasskeyAuthenticator = {0x6f9e3a4c,
                                                             0x1d2b,
                                                             0x4e7a,
                                                             {0x9c, 0x83, 0x5b, 0x2f, 0x1a, 0x0d, 0x7e, 0x64}};

namespace
{
    // Copy a QByteArray into a CoTaskMem buffer the OS will own/free after WebAuthNEncode*.
    bool toCoTaskMem(const QByteArray& data, DWORD* cb, PBYTE* pb)
    {
        *cb = 0;
        *pb = nullptr;
        if (data.isEmpty()) {
            return false;
        }
        auto* buffer = static_cast<PBYTE>(::CoTaskMemAlloc(static_cast<size_t>(data.size())));
        if (!buffer) {
            return false;
        }
        memcpy(buffer, data.constData(), static_cast<size_t>(data.size()));
        *cb = static_cast<DWORD>(data.size());
        *pb = buffer;
        return true;
    }

    QByteArray b64UrlToBytes(const QString& s)
    {
        return browserMessageBuilder()->getArrayFromBase64(s);
    }

    // Run a BrowserService passkey operation on the Qt GUI thread and return its JSON result.
    // STA COM dispatches calls on the GUI thread itself; BlockingQueuedConnection would then
    // deadlock, so invoke directly in that case.
    QJsonObject runOnGuiThread(std::function<QJsonObject()> op)
    {
        if (QThread::currentThread() == browserService()->thread()) {
            return op();
        }
        QJsonObject result;
        QMetaObject::invokeMethod(browserService(), [&]() { result = op(); }, Qt::BlockingQueuedConnection);
        return result;
    }

    bool isPasskeyError(const QJsonObject& response)
    {
        return response.isEmpty() || response.contains("errorCode");
    }
} // namespace

namespace WinPasskey
{
    Authenticator::Authenticator()
        : m_refCount(1)
    {
    }

    HRESULT STDMETHODCALLTYPE Authenticator::QueryInterface(REFIID riid, void** ppv) noexcept
    {
        if (!ppv) {
            return E_POINTER;
        }
        // The vendored header declares IID_IPluginAuthenticator but its definition lives in the
        // MIDL-generated _i.c we don't vendor; use __uuidof (from the MIDL_INTERFACE uuid) instead.
        if (riid == IID_IUnknown || riid == __uuidof(IPluginAuthenticator)) {
            *ppv = static_cast<IPluginAuthenticator*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }

    ULONG STDMETHODCALLTYPE Authenticator::AddRef() noexcept
    {
        return ++m_refCount;
    }

    ULONG STDMETHODCALLTYPE Authenticator::Release() noexcept
    {
        const ULONG count = --m_refCount;
        if (count == 0) {
            delete this;
        }
        return count;
    }

    HRESULT STDMETHODCALLTYPE Authenticator::MakeCredential(__RPC__in PCWEBAUTHN_PLUGIN_OPERATION_REQUEST request,
                                                            __RPC__out PWEBAUTHN_PLUGIN_OPERATION_RESPONSE response)
    {
        if (!response) {
            return E_POINTER;
        }
        *response = {};
        if (!request) {
            return E_INVALIDARG;
        }

        const auto& api = WinPasskeyApi::instance();
        if (!api.loaded) {
            return E_NOTIMPL;
        }

        PWEBAUTHN_CTAPCBOR_MAKE_CREDENTIAL_REQUEST decoded = nullptr;
        HRESULT hr = api.decodeMakeCredentialRequest(request->cbEncodedRequest, request->pbEncodedRequest, &decoded);
        if (FAILED(hr) || !decoded) {
            return FAILED(hr) ? hr : E_FAIL;
        }

        const auto options = WinPasskeyTranslator::makeCredentialRequestToOptions(decoded);
        const auto clientDataHash = WinPasskeyTranslator::clientDataHash(decoded);
        const auto rpName = WinPasskeyTranslator::rpName(decoded);
        api.freeDecodedMakeCredentialRequest(decoded);

        if (options.isEmpty() || clientDataHash.isEmpty()) {
            return E_INVALIDARG;
        }

        winPasskeyLog(QStringLiteral("MakeCredential: prompting"));
        const auto credential = runOnGuiThread([&]() {
            return browserService()->showPasskeysRegisterPromptForHash(options, clientDataHash, rpName, QString());
        });
        if (isPasskeyError(credential)) {
            winPasskeyLog(QStringLiteral("MakeCredential: prompt returned error/empty"));
            return NTE_USER_CANCELLED;
        }

        // The backend returns { id, response: { attestationObject, attestedAuthenticatorData, ... } }.
        // We need the attested authenticator data (AT flag + AAGUID + credential id + public key),
        // not the bare "authenticatorData" the browser path exposes for extensions.
        const auto inner = credential["response"].toObject();
        const auto authenticatorData = b64UrlToBytes(inner["attestedAuthenticatorData"].toString());
        if (authenticatorData.isEmpty()) {
            winPasskeyLog(QStringLiteral("MakeCredential: empty attestedAuthenticatorData"));
            return E_FAIL;
        }

        // Match the Windows-proven reference: pass only format type + authenticatorData at the current
        // struct version and let webauthn.dll build the CTAP response (attStmt {} for "none").
        WEBAUTHN_CREDENTIAL_ATTESTATION attestation = {};
        attestation.dwVersion = WEBAUTHN_CREDENTIAL_ATTESTATION_CURRENT_VERSION;
        attestation.pwszFormatType = WEBAUTHN_ATTESTATION_TYPE_NONE;
        attestation.cbAuthenticatorData = static_cast<DWORD>(authenticatorData.size());
        attestation.pbAuthenticatorData = reinterpret_cast<PBYTE>(const_cast<char*>(authenticatorData.constData()));

        DWORD cbEncoded = 0;
        PBYTE pbEncoded = nullptr;
        hr = api.encodeMakeCredentialResponse(&attestation, &cbEncoded, &pbEncoded);
        winPasskeyLog(
            QStringLiteral("MakeCredential: encode hr=0x%1 authDataBytes=%2 flags=0x%3 respBytes=%4")
                .arg(static_cast<quint32>(hr), 8, 16, QChar('0'))
                .arg(authenticatorData.size())
                .arg(authenticatorData.size() > 32 ? static_cast<quint8>(authenticatorData[32]) : 0, 2, 16, QChar('0'))
                .arg(cbEncoded));
        if (FAILED(hr)) {
            return hr;
        }

        response->cbEncodedResponse = cbEncoded;
        response->pbEncodedResponse = pbEncoded;

        // Push the freshly saved credential into the Windows autofill cache; without it the OS will
        // not offer this plugin for get() on that RP. Queued so the COM response returns first.
        if (auto* provider = Provider::instance()) {
            QMetaObject::invokeMethod(provider, &Provider::syncCredentials, Qt::QueuedConnection);
        }
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE Authenticator::GetAssertion(__RPC__in PCWEBAUTHN_PLUGIN_OPERATION_REQUEST request,
                                                          __RPC__out PWEBAUTHN_PLUGIN_OPERATION_RESPONSE response)
    {
        if (!response) {
            return E_POINTER;
        }
        *response = {};
        if (!request) {
            return E_INVALIDARG;
        }

        const auto& api = WinPasskeyApi::instance();
        if (!api.loaded) {
            return E_NOTIMPL;
        }

        PWEBAUTHN_CTAPCBOR_GET_ASSERTION_REQUEST decoded = nullptr;
        HRESULT hr = api.decodeGetAssertionRequest(request->cbEncodedRequest, request->pbEncodedRequest, &decoded);
        winPasskeyLog(QStringLiteral("GetAssertion: decode hr=0x%1").arg(static_cast<quint32>(hr), 8, 16, QChar('0')));
        if (FAILED(hr) || !decoded) {
            return FAILED(hr) ? hr : E_FAIL;
        }

        const auto options = WinPasskeyTranslator::getAssertionRequestToOptions(decoded);
        const auto clientDataHash = WinPasskeyTranslator::clientDataHash(decoded);
        api.freeDecodedGetAssertionRequest(decoded);

        if (options.isEmpty() || clientDataHash.isEmpty()) {
            winPasskeyLog(QStringLiteral("GetAssertion: bad request (options empty=%1, hash empty=%2)")
                              .arg(options.isEmpty())
                              .arg(clientDataHash.isEmpty()));
            return E_INVALIDARG;
        }

        winPasskeyLog(QStringLiteral("GetAssertion: prompting rpId=%1 allowCredentials=%2")
                          .arg(options["rpId"].toString())
                          .arg(options["allowCredentials"].toArray().size()));
        const auto credential = runOnGuiThread(
            [&]() { return browserService()->showPasskeysAuthenticationPromptForHash(options, clientDataHash); });
        if (isPasskeyError(credential)) {
            winPasskeyLog(QStringLiteral("GetAssertion: prompt returned error/empty (errorCode=%1)")
                              .arg(credential["errorCode"].toInt()));
            return NTE_NOT_FOUND;
        }

        // The backend returns { id, response: { authenticatorData, signature, userHandle }, type }.
        const auto inner = credential["response"].toObject();
        const auto authenticatorData = b64UrlToBytes(inner["authenticatorData"].toString());
        const auto signature = b64UrlToBytes(inner["signature"].toString());
        const auto credentialId = b64UrlToBytes(credential["id"].toString());
        const auto userHandle = b64UrlToBytes(inner["userHandle"].toString());
        if (authenticatorData.isEmpty() || signature.isEmpty()) {
            winPasskeyLog(QStringLiteral("GetAssertion: empty authenticatorData/signature in backend response"));
            return E_FAIL;
        }

        // Mirror the Windows-proven reference (KeePassPasskey EncodeAssertion): full current-version
        // assertion struct, userSelected=1 (our UI picked the credential), and user info only when a
        // user handle exists.
        WEBAUTHN_ASSERTION assertion = {};
        assertion.dwVersion = WEBAUTHN_ASSERTION_CURRENT_VERSION;
        assertion.cbAuthenticatorData = static_cast<DWORD>(authenticatorData.size());
        assertion.pbAuthenticatorData = reinterpret_cast<PBYTE>(const_cast<char*>(authenticatorData.constData()));
        assertion.cbSignature = static_cast<DWORD>(signature.size());
        assertion.pbSignature = reinterpret_cast<PBYTE>(const_cast<char*>(signature.constData()));
        assertion.Credential.dwVersion = WEBAUTHN_CREDENTIAL_CURRENT_VERSION;
        assertion.Credential.cbId = static_cast<DWORD>(credentialId.size());
        assertion.Credential.pbId = reinterpret_cast<PBYTE>(const_cast<char*>(credentialId.constData()));
        assertion.Credential.pwszCredentialType = WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY;
        assertion.cbUserId = static_cast<DWORD>(userHandle.size());
        assertion.pbUserId =
            userHandle.isEmpty() ? nullptr : reinterpret_cast<PBYTE>(const_cast<char*>(userHandle.constData()));

        WEBAUTHN_CTAPCBOR_GET_ASSERTION_RESPONSE assertionResponse = {};
        assertionResponse.WebAuthNAssertion = assertion;
        assertionResponse.dwNumberOfCredentials = 1;
        assertionResponse.lUserSelected = 1;

        WEBAUTHN_USER_ENTITY_INFORMATION userInfo = {};
        if (!userHandle.isEmpty()) {
            userInfo.dwVersion = WEBAUTHN_USER_ENTITY_INFORMATION_CURRENT_VERSION;
            userInfo.cbId = assertion.cbUserId;
            userInfo.pbId = assertion.pbUserId;
            assertionResponse.pUserInformation = &userInfo;
        }

        DWORD cbEncoded = 0;
        PBYTE pbEncoded = nullptr;
        hr = api.encodeGetAssertionResponse(&assertionResponse, &cbEncoded, &pbEncoded);
        winPasskeyLog(
            QStringLiteral("GetAssertion: encode hr=0x%1 authDataBytes=%2 sigBytes=%3 userIdBytes=%4 respBytes=%5")
                .arg(static_cast<quint32>(hr), 8, 16, QChar('0'))
                .arg(authenticatorData.size())
                .arg(signature.size())
                .arg(userHandle.size())
                .arg(cbEncoded));
        if (FAILED(hr)) {
            return hr;
        }

        response->cbEncodedResponse = cbEncoded;
        response->pbEncodedResponse = pbEncoded;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE
    Authenticator::CancelOperation(__RPC__in PCWEBAUTHN_PLUGIN_CANCEL_OPERATION_REQUEST request)
    {
        // PoC: the approval dialog drives cancellation via its own timeout / user action. A future
        // version should signal the in-flight GUI dialog matching request->transactionId to close.
        Q_UNUSED(request)
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE Authenticator::GetLockStatus(__RPC__out PLUGIN_LOCK_STATUS* lockStatus)
    {
        if (!lockStatus) {
            return E_POINTER;
        }
        // Locked when no database is unlocked: with nothing to authenticate against, report locked so
        // Windows can prompt the user to unlock KeePassXC first.
        const bool unlocked =
            runOnGuiThread([&]() -> QJsonObject {
                return browserService()->getAllPasskeyCredentials().isEmpty() ? QJsonObject() : QJsonObject{{"ok", 1}};
            }).contains("ok");
        *lockStatus = unlocked ? PluginUnlocked : PluginLocked;
        return S_OK;
    }

    AuthenticatorFactory::AuthenticatorFactory()
        : m_refCount(1)
    {
    }

    HRESULT STDMETHODCALLTYPE AuthenticatorFactory::QueryInterface(REFIID riid, void** ppv) noexcept
    {
        if (!ppv) {
            return E_POINTER;
        }
        if (riid == IID_IUnknown || riid == IID_IClassFactory) {
            *ppv = static_cast<IClassFactory*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }

    ULONG STDMETHODCALLTYPE AuthenticatorFactory::AddRef() noexcept
    {
        return ++m_refCount;
    }

    ULONG STDMETHODCALLTYPE AuthenticatorFactory::Release() noexcept
    {
        const ULONG count = --m_refCount;
        if (count == 0) {
            delete this;
        }
        return count;
    }

    HRESULT STDMETHODCALLTYPE AuthenticatorFactory::CreateInstance(IUnknown* outer, REFIID riid, void** ppv) noexcept
    {
        if (!ppv) {
            return E_POINTER;
        }
        *ppv = nullptr;
        if (outer) {
            return CLASS_E_NOAGGREGATION;
        }
        auto* instance = new (std::nothrow) Authenticator();
        if (!instance) {
            return E_OUTOFMEMORY;
        }
        const HRESULT hr = instance->QueryInterface(riid, ppv);
        instance->Release();
        return hr;
    }

    HRESULT STDMETHODCALLTYPE AuthenticatorFactory::LockServer(BOOL) noexcept
    {
        return S_OK;
    }
} // namespace WinPasskey
