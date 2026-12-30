# DualPack — Testing & Validation

## Automated Test Suite (`dualpack_tests.exe`)
All tests use benign synthetic payloads (`test_payload_a.exe`, `test_payload_b.exe`, `test_plugin.dll`) and deterministic snapshots where hardware/hypervisor states cannot be changed on the host machine.

### Core, Crypto, VM, PE & Packaging Tests
- `Crypto_SelfTestsAndUniqueKeys`, `Crypto_AesGcmTamperAndEnvelopeModes`, `Crypto_SecureBufferClearsOnRelease`
- `Vm_ArithmeticCallStackAndMemory`, `Vm_RejectsOutOfBoundsInvalidOpcodeAndInfiniteLoop`, `Vm_LaunchPolicyContainerEncryptAndTamper` (verifies `R0/R1/R2/R3` attestation and `protectionFlags` enforcement)
- `Pe_AnalyzeRuntimeAndPayload`, `Pe_StaticCrtRuntimeHasNoDynamicMsvcDlls`, `Pe_WriteAndReadCustomDpvmSection`
- `Packaging_PathTraversalAndDeduplication`, `Packaging_LargePayloadStreamingAndCorruption` (includes plaintext DPKG header `protectionFlags` tamper rejection)

### Protection Framework Tests (`tests/test_protection.cpp`)
- `Protection_ConfigStrictValidationAndRoundtrip`: Verifies JSON roundtrip and strict rejection of unknown keys, invalid policies, and contradictory `enabled=false, required=true` platform rules.
- `Protection_AntiSandboxEnvironmentsAndFalsePositiveReduction`: Simulates Normal Windows 11 (with Hyper-V/VBS `Microsoft Hv` active — verifies no false positive), Windows Sandbox (`WDAGUtilityAccount`), VirtualBox, VMware, and single-weak-signal fresh boot.
- `Protection_AntiDebuggerPoliciesAndDevOverride`: Verifies clean state, attached enforce block, `DUALPACK_ALLOW_DEBUGGER=1` override, and Audit mode.
- `Protection_PlatformSecurityMatrixAndTpmVsFtpm`: Verifies independent Required/Optional/Disabled combinations, TPM 2.0 vs fTPM distinction, HVCI/Secure Boot disabled handling, and live read-only host snapshot collection.
- `Protection_VmHardenedLoaderSignatureDbAndMultiEvidence`: Verifies built-in DB, invalid DB rejection, missing driver, unknown binary, single-marker `partial_evidence`, renamed/rehashed multi-marker `confirmed_match`, and real `VmLoader.pdb` verification when present.
- `Protection_IntegrityEngineCrc32Crc64AndConfigVerification`: Verifies CRC32 KAT (`0xCBF43926`), CRC64, `Valid`/`Modified`/`Missing` states, live memory/module check, and tampered config SHA-256 detection.
- `Protection_CustomBlacklistAndRuntimeEnforcement`: Verifies `matchMode="all"` (username + file path AND condition) and real end-to-end bundle execution blocked by a live blacklist file trigger.

## Environment Assumptions & Untested Live Environments
- VirtualBox, VMware, Windows Sandbox, and TPM-absent / Secure-Boot-disabled states are tested via deterministic `EnvironmentSnapshot` and `PlatformSecuritySnapshot` fixtures on the host Windows 11 machine; live execution inside physical VirtualBox/VMware/Windows Sandbox guests was not performed in this test environment.
- Interactive WebView2 clicks in the Protection UI were not exercised by an automated UI driver; backend JSON RPC and `.dpproj` serialization were verified directly in C++.
