# DualPack

DualPack is a C++20 Windows application that bundles two files (EXE, DLL, BAT, CMD, PS1, VBS, SYS, or custom types) into a single self-contained executable, and launches both payloads from a verified, encrypted container at runtime.

It ships with a WebView2-based desktop UI, a headless CLI, a custom binary package format, and an optional modular runtime-protection layer (integrity checks, anti-sandbox/anti-debug assessment, process protection, and an optional kernel driver), all built on real, testable C++ backends — no mock data, no decorative-only UI state.

## Features

- **OneFile bundling** — packages two independent payloads plus optional companion files into one PE32+ executable, with sequential or simultaneous launch.
- **Custom package format (`.dpvm` / DPKG v2)** — per-build AES-256-GCM authenticated encryption (Windows CNG), HKDF-SHA256 subkey derivation, SHA-256 manifest and payload verification, and streaming support for large files.
- **Metadata & icon editor** — rewrites `RT_VERSION` (product/file version, company, copyright, language, …) and `RT_GROUP_ICON` directly on the produced executable.
- **PE / binary analysis** — section-by-section disk vs. virtual-memory layout, per-section Shannon entropy, data directories, import table, and Authenticode status.
- **Custom VM (`DPVM`)** — a small register-based bytecode VM used to encode and verify launch policy, independent from the native payloads it protects.
- **Protection profiles** — opt-in modules (anti-sandbox, anti-debugger, integrity/anti-dumper, process & child-process protection, instance limiting, environment blacklist, Windows/platform requirements, webhook notifications) with `audit` / `warn` / `enforce` policies and honest compatibility/cost reporting per module. All checks run in user mode via standard Win32/CNG/WinTrust/Psapi APIs; nothing here hides processes, disables security software, or evades debugging/sandbox detection.
- **Optional kernel driver** (`DualPackProtector.sys`) — a documented WDM x64 driver using `ObRegisterCallbacks` / process / image-load notify routines to strip unauthorized handles to protected processes. Disabled by default, builds only when the WDK is present, and requires an elevated, signed install.
- **Build pipeline & verification** — every build runs CNG self-tests, container sealing, metadata/icon injection, post-build integrity verification, and produces a full build report (hashes, applied protections, test results, warnings).

## Project layout

```
bundler/
├── CMakeLists.txt
├── cli/             # DualPackCLI — headless build/verify CLI
├── runtime/          # DualPackRuntime stub entry point
├── driver/           # Optional DualPackProtector.sys kernel driver
├── resources/         # Icons, .rc resource scripts
├── src/
│   ├── app/           # Win32 + WebView2 host, JSON bridge
│   ├── bundler/       # BundlerEngine (build orchestration)
│   ├── core/          # JSON, paths, Result/Expected helpers
│   ├── compression/   # Windows Compression API wrapper
│   ├── crypto/        # AES-256-GCM, key management (CNG)
│   ├── metadata/       # Version resource & icon editing
│   ├── packaging/      # DPKG v2 package format
│   ├── pe/            # PE section/analysis & section builder
│   ├── process/        # Process launching & lifecycle
│   ├── protection/     # Protection modules (see docs/ARCHITECTURE.md)
│   ├── runtime/         # RuntimeEngine (the stub that runs inside the bundle)
│   ├── security/        # Code signing, compatibility, integrity verification
│   ├── storage/         # Build history store
│   └── vm/             # Custom DPVM bytecode VM
├── tests/              # Unit + integration tests (incl. benign test payloads)
├── ui/                 # WebView2 frontend (HTML/CSS/JS, no framework)
└── docs/               # Architecture, package format, security model, etc.
```

## Building

Prerequisites: Windows 10/11 (x64), Visual Studio 2022 (MSVC, C++20) + Windows SDK, CMake 3.20+. The WebView2 GUI target additionally needs the `Microsoft.Web.WebView2` NuGet package (auto-detected from the NuGet cache, or pass `-DWEBVIEW2_SDK_DIR=...`).

```powershell
cmake -B build -S . -G "Visual Studio 17 2022" -A x64
cmake --build build --config Release --parallel
```

Produced under `build\Release\`:

| Binary | Purpose |
|---|---|
| `DualPack.exe` | WebView2 desktop bundler & diagnostics UI |
| `DualPackRuntime.exe` | Static-CRT runtime stub embedded in every bundle |
| `DualPackCLI.exe` | Headless build/verify CLI |
| `dualpack_tests.exe` | Automated unit & integration test suite |

Run the tests:

```powershell
ctest --test-dir build -C Release --output-on-failure
```

The optional kernel driver (`DualPackProtector.sys`) builds automatically as an extra target when a Windows Driver Kit (WDK) 10 installation is detected; it is otherwise skipped.

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — module layout, build/runtime pipeline, user-mode/kernel-mode boundary.
- [docs/PACKAGE_FORMAT.md](docs/PACKAGE_FORMAT.md) — `.dpvm` PE section, DPKG v2 container, key envelope, streaming chunks.
- [docs/CUSTOM_VM.md](docs/CUSTOM_VM.md) — the `DPVM` instruction set and execution model.
- [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md) — protected assets, cryptographic controls, and the project's false-positive / no-evasion policy.
- [docs/PROTECTION_POLICIES.md](docs/PROTECTION_POLICIES.md), [docs/PROCESS_PROTECTION.md](docs/PROCESS_PROTECTION.md), [docs/DETECTION_DATABASE.md](docs/DETECTION_DATABASE.md), [docs/WINDOWS_COMPATIBILITY.md](docs/WINDOWS_COMPATIBILITY.md), [docs/WEBHOOK_SYSTEM.md](docs/WEBHOOK_SYSTEM.md), [docs/PRESET_FORMAT.md](docs/PRESET_FORMAT.md), [docs/INTEGRITY_ENGINE.md](docs/INTEGRITY_ENGINE.md) — individual subsystem references.
- [docs/TESTING.md](docs/TESTING.md) — test strategy and coverage.
- [docs/LIMITATIONS.md](docs/LIMITATIONS.md) — known limitations, stated plainly.

## Security — honest disclaimer

DualPack is a **basic-level packaging tool**, not a professional software protection system. Users should understand the following before relying on it:

- **Payloads are written to disk at runtime.** When the bundled EXE runs, the encrypted payloads are decrypted and extracted to a temporary directory on disk before they are launched. While DualPack attempts to clean up these files after the child processes exit, the decrypted payloads exist as ordinary files on the filesystem for the entire duration of execution. Any process or user with access to that temp directory can read, copy, or analyze them.
- **The `StandardEnvelope` key model is not secure against reverse engineering.** In zero-configuration mode (the default), all material needed to decrypt the payloads is embedded inside the EXE itself. This prevents casual hex-editor inspection of the payload bytes, but a determined reverse engineer can extract the key material and decrypt the payloads statically. For meaningful key secrecy, use `Passphrase` or `DPAPI` key modes — but even then, the payloads must be decrypted to disk before execution.
- **Protection checks are user-mode only and trivially bypassable.** Anti-debug, anti-sandbox, integrity, and blacklist checks all run in user mode via standard Win32 APIs. A debugger, hook, or kernel driver can intercept or spoof every one of these calls. These checks raise the bar for casual tampering; they do not stop a skilled analyst.
- **The optional kernel driver does not change this fundamentally.** `DualPackProtector.sys` strips unauthorized process handles, which makes live debugging harder, but the payloads are still decrypted files on disk that can be copied before they are launched.
- **Encryption ≠ code virtualization.** AES-256-GCM protects payload confidentiality at rest (inside the bundle). Once decrypted and written to disk, the payload is a normal, unprotected executable.
- **This is not a substitute for commercial software protection** (VMProtect, Themida, etc.) and is not advertised as one.

For more detail, see [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md) and [docs/LIMITATIONS.md](docs/LIMITATIONS.md).

## Design principles

- No protection mechanism is presented as an absolute security guarantee. A decrypted program is always inspectable in memory and on disk; encryption is not confused with code virtualization; a packer alone does not provide security.
- No aggressive anti-debug/anti-sandbox technique interferes with legitimate debuggers, security software, or Windows Defender. `PlatformSecurity` checks are strictly read-only.
- Every feature in the UI is backed by a real C++ implementation — there are no placeholder toggles or fabricated results. Untested or unimplemented features are not reported as working.

## License

This project is licensed under the [MIT License](LICENSE).
