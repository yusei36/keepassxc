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

#ifndef KEEPASSXC_WINPASSKEYPROVIDER_H
#define KEEPASSXC_WINPASSKEYPROVIDER_H

// This header is intentionally free of <windows.h> so it can be included from Qt GUI translation
// units (e.g. MainWindow.cpp) without the Win32 MessageBox/min/max macros clobbering KeePassXC code.
// All Windows types live in the .cpp.

#include <QObject>
#include <QtGlobal>

class DatabaseWidget;

namespace WinPasskey
{
    // Owns the native Windows passkey-provider lifecycle: registers the COM class object so Windows
    // can activate our in-process IPluginAuthenticator, registers the authenticator with the platform
    // (WebAuthNPluginAddAuthenticator), and keeps the OS autofill credential cache in sync with the
    // open database. Only meaningful inside an MSIX-packaged process; isAvailable() reflects that.
    class Provider : public QObject
    {
        Q_OBJECT

    public:
        explicit Provider(QObject* parent = nullptr);
        ~Provider() override;

        // True only when running inside an MSIX package and the webauthn.dll plugin API is present.
        static bool isAvailable();

        // The running provider, if any; lets the COM authenticator request a cache re-sync.
        static Provider* instance();

        // Register the COM class object + authenticator with Windows. Idempotent. Returns true on success.
        bool start();
        // Unregister from Windows and revoke the COM class object.
        void stop();

    public slots:
        // Sync the OS autofill cache to the currently open database. Windows only offers this plugin
        // for get() when a matching credential is in that cache, so this must run after every change.
        void syncCredentials();
        // Wire to databaseUnlocked.
        void onDatabaseUnlocked(DatabaseWidget* dbWidget);
        // Clear the OS autofill cache so locked-database credentials are not advertised.
        void onDatabaseLocked(DatabaseWidget* dbWidget);

    private:
        bool registerClassObject();
        void revokeClassObject();
        bool addAuthenticator();
        void removeAuthenticator();

        bool m_started = false;
        quint32 m_classRegistration = 0; // DWORD cookie from CoRegisterClassObject
    };
} // namespace WinPasskey

#endif // KEEPASSXC_WINPASSKEYPROVIDER_H
