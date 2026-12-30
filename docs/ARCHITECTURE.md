# DualPack Protection Framework — Architecture

## 1. Overview
DualPack is a C++20 Windows packaging and modular software protection platform built around two static core libraries (`dualpack_core` `/MD` for GUI/CLI/Tests and `dualpack_core_static` `/MT` for the standalone `DualPackRuntime.exe` stub) plus `dualpack_bundler` and a WebView2 desktop frontend.

## 2. Module Responsibilities (`src/protection/`)
| Module | Files | Responsibility |
|---|---|---|
| **ProtectionCore** | `ProtectionTypes.hpp`, `ProtectionOrchestrator.hpp/.cpp` | Unified policy orchestration (`evaluateLive`), structured JSON reporting, block-reason aggregation. |
| **PolicyManager / Config** | `ProtectionConfig.cpp` | Strict JSON schema serialization and validation (`fromJsonStrict`), rejecting unknown keys, invalid policy names, and contradictory requirements. |
| **EnvironmentAssessment** | `EnvironmentAssessment.hpp/.cpp` | Modular Anti-Sandbox scoring across hardware capability consistency, CPUID hypervisor vendor inspection, SMBIOS firmware metadata, and guest device/account artifacts with false-positive suppression for Windows 11 Hyper-V/VBS. |
| **DebuggerAssessment** | `DebuggerAssessment.hpp/.cpp` | Modular user-mode debugger state checks (`IsDebuggerPresent`, `CheckRemoteDebuggerPresent`, thread debug registers `Dr0-Dr3`) with `DUALPACK_ALLOW_DEBUGGER=1` dev override and graceful policies. |
| **IntegrityEngine** | `IntegrityEngine.hpp/.cpp` | IEEE 802.3 CRC32, ECMA-182 CRC64, CNG SHA-256 verification, in-memory PE header and `.text` RX permission validation, loaded module backing-file consistency, and configuration digest verification. |
| **BinarySignatureDatabase** | `BinarySignatureDatabase.hpp/.cpp` | Versioned JSON signature database with strict schema validation and built-in verified markers extracted from `VMHardenedLoader`. |
| **DriverIdentity** | `DriverIdentity.hpp/.cpp` | Filename- and SHA-256-independent binary/PE inspection, `EnumDeviceDrivers` scanning, and `HKLM\SYSTEM\CurrentControlSet\Services\*\Parameters\DynDataDirectory` inspection with multi-evidence threshold enforcement. |
| **PlatformSecurity** | `PlatformSecurity.hpp/.cpp` | Read-only OS/firmware checks for HVCI, TPM 2.0, fTPM, Secure Boot, IOMMU (ACPI DMAR/IVRS), VBS, and Memory Integrity with independent `Disabled`/`Optional`/`Required` policies. |
| **BlacklistEvaluator** | `BlacklistEvaluator.hpp/.cpp` | Custom environment blacklist supporting usernames, computer names, file/folder paths (`%ENV%` expansion), running processes, registry keys, and env vars with `any` (OR) and `all` (AND) rule combination modes. |

## 3. Packaging & Runtime Execution Flow
1. **Build (`BundlerEngine`):** Applies `RT_VERSION`, UAC manifest, and `RT_GROUP_ICON` to the runtime stub, measures `.text` and `.rsrc` 64-bit SHA-256 digests, hashes `ProtectionConfig`, seals payloads (`PackageFormat` DPKG v2 with AES-256-GCM + HKDF-SHA256) and `CustomVm` policy bytecode, injects `.dpvm`, optionally Authenticode-signs, and runs mandatory post-build verification (`IntegrityVerifier`).
2. **Runtime (`RuntimeEngine`):** Validates PE headers, parses and authenticates DPKG v2 (checking fixed-header `protectionFlags`/`packageVersion` against the authenticated manifest), verifies `.text`/`.rsrc` hashes under `ProtRuntimeIntegrity`, checks Authenticode status (`invalid_hash` always rejected; strict trust enforced when `runtimeCheckMode >= 2`), executes `CustomVm` and verifies `R0/R1/R2/R3` attestation, then runs `ProtectionOrchestrator::evaluateLive(...)` before launching payloads.

## 4. User-Mode vs Kernel-Mode Boundary
All assessment modules in DualPack execute strictly in **user mode** using standard Win32/CNG/TBS/WinTrust/Psapi/Setup/Registry APIs. No custom kernel driver is required or installed by DualPack, keeping the attack surface minimal and preserving full HVCI and Windows Defender compatibility.
