# DualPack — Protection Policies

## Central Policy Architecture
All runtime protection engines share a single strict JSON schema (`ProtectionConfig`, `schema_version = 1`) serialized inside the AES-256-GCM encrypted `PackageManifest` and evaluated via `ProtectionOrchestrator::evaluateLive(...)` before payloads are launched.

## Policy Actions
- `audit`: Records structured findings and publishes events on `ProtectionEventBus` without blocking.
- `warn`: Records warnings and publishes warning events without blocking.
- `enforce`: Blocks application launch cleanly before any payload executes and notifies configured failure webhooks.
- `terminate`: Available for periodic runtime integrity monitoring (`RuntimeIntegrityMonitor`) to terminate the session if executable sections are tampered mid-execution.

## Policy Modules
1. **Windows Compatibility** (`windows_compatibility`): Minimum Windows build, architecture, and multi-source OS version anti-spoofing.
2. **Internet Requirement** (`internet_requirement`): Optional HTTPS connectivity probe (`WinHTTP` with full TLS verification).
3. **Instance Control** (`instance_control`): `unlimited`, `per_user`, `per_session`, `system_wide`, `custom_limit` (1..64) with DACL-protected mutexes, stale PID recovery, and duplicate behaviors (`block_new`, `notify_existing`, `activate_existing`, `exit_silently`, `custom_message`).
4. **Anti-Sandbox** (`anti_sandbox`): Weighted multi-signal scoring with Hyper-V/VBS (`Microsoft Hv`) false-positive suppression.
5. **Anti-Debugger & TitanHide** (`anti_debugger`): PEB + `NtQueryInformationProcess` (`ProcessDebugPort`, `ProcessDebugObjectHandle`, `ProcessDebugFlags`) + `Dr0-Dr3` + TitanHide device/binary marker detection + `DUALPACK_ALLOW_DEBUGGER=1` dev override.
6. **Memory Integrity & Anti-Dumper** (`anti_dumper` + `MemoryIntegrity`): Read-only PE header, RX section protection, and loaded module backing-file consistency.
7. **VMHardenedLoader Detection** (`vmhardenedloader`): Filename- and SHA-256-independent multi-evidence verification.
8. **Platform Requirements** (`platform_requirements`): Independent `Disabled`/`Optional`/`Required` checks for HVCI, TPM 2.0, fTPM, Secure Boot, IOMMU, VBS, and Memory Integrity.
9. **Custom Environment Blacklist** (`blacklist`): Usernames, computer names, `%ENV%` file/folder paths, running processes, registry keys, and env vars in `any` (OR) or `all` (AND) mode.
