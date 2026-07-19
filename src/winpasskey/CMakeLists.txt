#  Copyright (C) 2026 KeePassXC Team <team@keepassxc.org>
#
#  This program is free software: you can redistribute it and/or modify
#  it under the terms of the GNU General Public License as published by
#  the Free Software Foundation, either version 2 or (at your option)
#  version 3 of the License.
#
#  This program is distributed in the hope that it will be useful,
#  but WITHOUT ANY WARRANTY; without even the implied warranty of
#  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
#  GNU General Public License for more details.
#
#  You should have received a copy of the GNU General Public License
#  along with this program.  If not, see <http://www.gnu.org/licenses/>.

set(winpasskey_SOURCES
        WinPasskeyApi.cpp
        WinPasskeyTranslator.cpp
        WinPasskeyAuthenticator.cpp
        WinPasskeyProvider.cpp)

add_library(winpasskey STATIC ${winpasskey_SOURCES})
target_compile_definitions(winpasskey PRIVATE KPXC_BUILDING_CORE)

# Vendored Microsoft Plugin Authenticator headers (github.com/microsoft/webauthn, MIT). The installed
# Windows SDK only declares these under EXPERIMENTAL_ names; the vendored copies declare the stable
# API that webauthn.dll exports. The functions are resolved at runtime (see WinPasskeyApi.cpp), so no
# webauthn.lib import is required here.
target_include_directories(winpasskey PRIVATE ${CMAKE_SOURCE_DIR}/src/thirdparty/webauthn)

target_link_libraries(winpasskey
        keepassxc_core
        ${browser_LIB}
        Qt6::Core
        WindowsApp.lib
        Ole32.lib)
