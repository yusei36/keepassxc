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

#ifndef KEEPASSXC_WINPASSKEYAUTHENTICATOR_H
#define KEEPASSXC_WINPASSKEYAUTHENTICATOR_H

#include "WinPasskeyApi.h"

#include <atomic>

// The CLSID Windows uses to activate this in-process passkey provider. It must match the COM server
// registration in the MSIX AppxManifest.xml and the value passed to WebAuthNPluginAddAuthenticator.
// {6f9e3a4c-1d2b-4e7a-9c83-5b2f1a0d7e64}
extern "C" const GUID CLSID_KeePassXCPasskeyAuthenticator;

namespace WinPasskey
{
    // COM server implementing the Windows Plugin Authenticator contract. Each method is invoked by
    // Windows on a COM thread; the implementation marshals onto the Qt GUI thread (via the
    // BrowserService) to run the existing approval dialog and Botan-backed credential logic, then
    // re-encodes the result into the CTAP CBOR response Windows expects.
    class Authenticator : public IPluginAuthenticator
    {
    public:
        Authenticator();
        virtual ~Authenticator() = default;

        // IUnknown
        HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) noexcept override;
        ULONG STDMETHODCALLTYPE AddRef() noexcept override;
        ULONG STDMETHODCALLTYPE Release() noexcept override;

        // IPluginAuthenticator. The OS passes a caller-owned response struct for us to populate; we
        // allocate its pbEncodedResponse buffer with CoTaskMemAlloc for the OS to free.
        HRESULT STDMETHODCALLTYPE MakeCredential(__RPC__in PCWEBAUTHN_PLUGIN_OPERATION_REQUEST request,
                                                 __RPC__out PWEBAUTHN_PLUGIN_OPERATION_RESPONSE response) override;
        HRESULT STDMETHODCALLTYPE GetAssertion(__RPC__in PCWEBAUTHN_PLUGIN_OPERATION_REQUEST request,
                                               __RPC__out PWEBAUTHN_PLUGIN_OPERATION_RESPONSE response) override;
        HRESULT STDMETHODCALLTYPE
        CancelOperation(__RPC__in PCWEBAUTHN_PLUGIN_CANCEL_OPERATION_REQUEST request) override;
        HRESULT STDMETHODCALLTYPE GetLockStatus(__RPC__out PLUGIN_LOCK_STATUS* lockStatus) override;

    private:
        std::atomic<ULONG> m_refCount;
    };

    // IClassFactory that hands Windows an Authenticator instance when the CLSID is activated.
    class AuthenticatorFactory : public IClassFactory
    {
    public:
        AuthenticatorFactory();

        HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) noexcept override;
        ULONG STDMETHODCALLTYPE AddRef() noexcept override;
        ULONG STDMETHODCALLTYPE Release() noexcept override;

        HRESULT STDMETHODCALLTYPE CreateInstance(IUnknown* outer, REFIID riid, void** ppv) noexcept override;
        HRESULT STDMETHODCALLTYPE LockServer(BOOL lock) noexcept override;

    private:
        std::atomic<ULONG> m_refCount;
    };
} // namespace WinPasskey

#endif // KEEPASSXC_WINPASSKEYAUTHENTICATOR_H
