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

#include "WinPasskeyApi.h"

#include <QDateTime>
#include <QDebug>
#include <QDir>
#include <QFile>
#include <QTextStream>

void winPasskeyLog(const QString& message)
{
    const auto line = QStringLiteral("[%1] %2").arg(QDateTime::currentDateTime().toString(Qt::ISODate), message);
    qWarning().noquote() << "winpasskey:" << message;

    QFile file(QDir(QDir::tempPath()).filePath(QStringLiteral("KeePassXC-winpasskey.log")));
    if (file.open(QIODevice::Append | QIODevice::Text)) {
        QTextStream(&file) << line << '\n';
    }
}

namespace WinPasskeyApi
{
    namespace
    {
        template <typename T> bool resolve(HMODULE module, const char* name, T& target)
        {
            target = reinterpret_cast<T>(::GetProcAddress(module, name));
            if (!target) {
                winPasskeyLog(QStringLiteral("GetProcAddress failed for %1").arg(QString::fromLatin1(name)));
            }
            return target != nullptr;
        }

        Api loadApi()
        {
            Api api;

            // webauthn.dll is a system DLL; load it by bare name so the OS resolves it from System32.
            HMODULE module = ::LoadLibraryW(L"webauthn.dll");
            if (!module) {
                winPasskeyLog(QStringLiteral("LoadLibrary(webauthn.dll) failed, error %1")
                                  .arg(static_cast<qulonglong>(::GetLastError())));
                return api;
            }

            bool ok = true;
            ok &= resolve(module, "WebAuthNPluginAddAuthenticator", api.addAuthenticator);
            ok &= resolve(module, "WebAuthNPluginFreeAddAuthenticatorResponse", api.freeAddAuthenticatorResponse);
            ok &= resolve(module, "WebAuthNPluginRemoveAuthenticator", api.removeAuthenticator);
            ok &= resolve(module, "WebAuthNPluginGetAuthenticatorState", api.getAuthenticatorState);

            ok &= resolve(module, "WebAuthNPluginAuthenticatorAddCredentials", api.addCredentials);
            ok &= resolve(module, "WebAuthNPluginAuthenticatorRemoveCredentials", api.removeCredentials);
            ok &= resolve(module, "WebAuthNPluginAuthenticatorRemoveAllCredentials", api.removeAllCredentials);
            ok &= resolve(module, "WebAuthNPluginAuthenticatorGetAllCredentials", api.getAllCredentials);
            ok &= resolve(
                module, "WebAuthNPluginAuthenticatorFreeCredentialDetailsArray", api.freeCredentialDetailsArray);

            ok &= resolve(module, "WebAuthNDecodeMakeCredentialRequest", api.decodeMakeCredentialRequest);
            ok &= resolve(module, "WebAuthNFreeDecodedMakeCredentialRequest", api.freeDecodedMakeCredentialRequest);
            ok &= resolve(module, "WebAuthNEncodeMakeCredentialResponse", api.encodeMakeCredentialResponse);
            ok &= resolve(module, "WebAuthNDecodeGetAssertionRequest", api.decodeGetAssertionRequest);
            ok &= resolve(module, "WebAuthNFreeDecodedGetAssertionRequest", api.freeDecodedGetAssertionRequest);
            ok &= resolve(module, "WebAuthNEncodeGetAssertionResponse", api.encodeGetAssertionResponse);

            // Intentionally keep the module loaded for the process lifetime (webauthn.dll is a system
            // DLL that is already mapped); do not FreeLibrary so the resolved pointers stay valid.
            api.loaded = ok;
            winPasskeyLog(QStringLiteral("webauthn.dll loaded; all plugin symbols resolved: %1")
                              .arg(ok ? QStringLiteral("yes") : QStringLiteral("NO")));
            return api;
        }
    } // namespace

    const Api& instance()
    {
        static const Api api = loadApi();
        return api;
    }
} // namespace WinPasskeyApi
