# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

KeePassXC is a cross-platform (Windows/macOS/Linux) C++20 / Qt password manager that reads and writes the KDBX (KeePass) database format. The codebase is security-sensitive: cryptography and database serialization must not be changed casually.

## Build, format, and test

This is a CMake project. On this machine it is configured for Windows with the MSVC toolchain, vcpkg, and Qt6 — the active build directory is `out/build/x64-Debug` (Ninja generator). Config comes from `CMakeSettings.json` (Visual Studio); there is no `CMakePresets.json` despite what some docs imply.

- Configure (if needed): `cmake -B out/build/x64-Debug -G Ninja -DCMAKE_TOOLCHAIN_FILE=<vcpkg>/scripts/buildsystems/vcpkg.cmake -DCMAKE_PREFIX_PATH=<Qt>/msvc2022_64`
- Build: `cmake --build out/build/x64-Debug` (or `ninja` from inside that directory)
- Run all tests: `ctest` from the build directory (add `-j <n>` to parallelize, `--output-on-failure` for detail)
- Run a single test: `ctest -R <TestName> -V` (e.g. `ctest -R testkdbx4 -V`). Test names are lowercase, derived from the `tests/Test*.cpp` files.
- Format (required before commit): `cmake --build out/build/x64-Debug --target format` — runs clang-format using `.clang-format`. The `format` target uses a Unix-shell `find | xargs` pipeline (`cmake/CLangFormat.cmake`), so on Windows run it from a shell that provides those tools (Git Bash / MSYS2) or format changed files with `clang-format -style=file -i <files>`.

vcpkg dependencies are declared in `vcpkg.json`. Feature toggles (browser, SSH agent, fdosecrets, networking, tests, GUI tests, ASAN) are CMake options documented in `INSTALL.md`.

## Architecture

The dependency direction is roughly: `gui` / `cli` / integration adapters → `core` → `format` / `crypto` / `keys`. Lower layers never depend on the GUI.

- **`src/core`** — the data model. `Database` owns a root `Group`; groups contain child groups and `Entry` objects. `Metadata` holds database-level settings. These are `QObject`s that emit signals (`modified`, `groupAdded`, `entryAdded`, etc.); the rest of the app reacts via Qt signal/slot connections rather than polling. `ModifiableObject` is the base that tracks the dirty/modified state that drives "needs saving". Also here: password/passphrase generation, TOTP, password health, merge logic (`Merger.cpp`), and `Config` (app settings).

- **`src/format`** — KDBX readers/writers and importers/exporters. `KeePass2Reader`/`KeePass2Writer` dispatch to version-specific `Kdbx3*`/`Kdbx4*` classes; `KdbxXmlReader`/`KdbxXmlWriter` handle the inner XML payload. Importers exist for KeePass1, CSV, 1Password, Bitwarden, and Proton Pass. **Security-sensitive — do not change the serialization format or algorithms without expert review and passing tests.**

- **`src/crypto`** — cryptographic primitives, symmetric ciphers, and key derivation (Argon2 / AES-KDF), backed by Botan. **Security-sensitive — same caution as `format`.**

- **`src/keys`** — the credential types that unlock a database: `CompositeKey` aggregates `PasswordKey`, `FileKey`, and `ChallengeResponseKey` (YubiKey/OnlyKey hardware tokens, in `keys/drivers`).

- **`src/gui`** — the Qt UI. `main.cpp` is the app entry point. Lifecycle flows through `MainWindow` → `DatabaseTabWidget` (one tab per open database) → `DatabaseWidget` (open/lock/edit a single database, emits `emitActiveDatabaseChanged()`). UI layouts are `.ui` files compiled to `ui_*.h` headers. Subdirectories cover entry/group editors, dialogs, settings, OS-specific utils (`osutils/`), and styles.

- **`src/cli`** — `keepassxc-cli`. Each subcommand (Add, Edit, Export, Merge, Generate, …) is a `Command` subclass; `DatabaseCommand` is the base for commands that operate on an opened database.

- **Integration adapters** — `src/browser` (browser extension + passkeys via local named pipe), `src/sshagent`, `src/fdosecrets` (Linux Secret Service), `src/keeshare` (shared/synced groups), `src/quickunlock` (Touch ID / Windows Hello). These bridge the core model to external systems and are good places to copy signal-wiring patterns.

- **`tests/`** — QTest-based. Unit tests are `tests/Test*.cpp`; GUI tests live in `tests/gui/` (built only with `-DWITH_GUI_TESTS=ON`). When adding a feature, add cases to the existing relevant test file rather than creating new infrastructure.

## Conventions

- C++20, Qt idioms throughout: `QObject`-derived classes, `Q_OBJECT`, signals/slots, `QScopedPointer`/`QSharedPointer` for ownership.
- Naming is `lowerCamelCase`; member variables are prefixed `m_`. Indent 4 spaces in C++, 2 spaces in `.ui` files. Class member order matters: `public` → `signals` → `public slots` → `private slots` → `private` (see `.github/CONTRIBUTING.md` for the full style guide).
- Pointer/reference style: `int* count;`, `const QString& string;` (binds to the type).
- `.ui` (Qt Designer XML) changes are non-trivial to review — prefer small, surgical edits.
- Commit messages: present tense, imperative mood, first line ≤72 chars. Reference issues/PRs; use "Fixes #N" for fixes. Branch model is git-flow-lite off `develop` (`feature/<name>`, `fix/<name>`).
- Run the `format` target before committing; update translations via `python ./release-tool.py i18n lupdate` when you touch user-facing strings.
