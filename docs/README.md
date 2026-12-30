# DualPack Documentation

DualPack is a C++20 + WebView2 Windows OneFile Bundler that packages two payloads (`EXE`, `DLL`, `BAT`, `CMD`, `PS1`, `VBS`, `SYS`, or user-defined file types) into a single standalone PE32+ executable with per-build AES-256-GCM encryption, Windows Compression API chunked streaming, a deterministic launch-policy Custom VM (`DPVM`), Windows `RT_VERSION` / `RT_GROUP_ICON` resource editing, and post-build verification.

## Documents

- [ARCHITECTURE.md](ARCHITECTURE.md) — Module layout, Win32/WebView2 JSON RPC bridge, and runtime execution pipeline.
- [PACKAGE_FORMAT.md](PACKAGE_FORMAT.md) — Binary specification for the `.dpvm` PE section, `DPKG` v2 container, `KeyEnvelope`, and streaming chunk frames.
- [CUSTOM_VM.md](CUSTOM_VM.md) — Register-based `DPVM` instruction set, container sealing, memory/cycle bounds, and compatibility scope.
- [SECURITY_MODEL.md](SECURITY_MODEL.md) — Threat model, protected assets, attack surface, honest limitations, and measured test/performance results.

## Build & Test Commands

```powershell
cmake -S . -B build -G "Visual Studio 17 2022" -A x64
cmake --build build --config Release --parallel
.\build\Release\dualpack_tests.exe
.\build\Release\DualPack.exe
```
