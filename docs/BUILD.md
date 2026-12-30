# DualPack — Build Guide

## Prerequisites
- Windows 10 / Windows 11 (x64)
- Visual Studio 2022 (MSVC C++20 toolset) + Windows 10/11 SDK
- CMake 3.20+
- Optional (for GUI `DualPack.exe`): Microsoft.Web.WebView2 NuGet package (auto-discovered from `%USERPROFILE%\.nuget\packages\microsoft.web.webview2\*` or passed via `-DWEBVIEW2_SDK_DIR=...`)

## Configure & Build (Release x64)
```powershell
cmake -B build -S . -G "Visual Studio 17 2022" -A x64
cmake --build build --config Release --parallel
```

## Build Artifacts (`build\Release\`)
- `DualPack.exe` — WebView2 desktop bundler & diagnostics UI (`/MD`)
- `DualPackRuntime.exe` — Standalone static-CRT runtime stub (`/MT`, `/DEBUG:NONE`, zero external MSVC runtime DLL dependency)
- `DualPackCLI.exe` — Headless `.dpproj` build/verify CLI
- `dualpack_tests.exe` — Automated C++ unit and end-to-end integration test suite

## Run Tests
```powershell
.\build\Release\dualpack_tests.exe
ctest --test-dir build -C Release --output-on-failure
```
