# DualPack — Windows Version Compatibility & Anti-Spoofing

## Verified GA Windows Builds
| Preset ID | Release | Minimum Build | Status |
|---|---|---|---|
| `win10_1809` | Windows 10 1809 | `17763` | Verified GA |
| `win10_1903` | Windows 10 1903 | `18362` | Verified GA |
| `win10_2004` | Windows 10 2004 | `19041` | Verified GA |
| `win10_21h2` | Windows 10 21H2 | `19044` | Verified GA |
| `win10_22h2` | Windows 10 22H2 | `19045` | Verified GA |
| `win11_21h2` | Windows 11 21H2 | `22000` | Verified GA |
| `win11_22h2` | Windows 11 22H2 | `22621` | Verified GA |
| `win11_23h2` | Windows 11 23H2 | `22631` | Verified GA |
| `win11_24h2` | Windows 11 24H2 | `26100` | Verified GA |
| `win11_25h2` | Windows 11 25H2 | `26200` | Verified GA |
| `win11_26h1` / `win11_26h2` | Unreleased / Unverified | Rejected | Use `custom` with explicit build |

## Multi-Source Anti-Spoofing (Counter to HideYourVersion / OS Build Patchers)
`WindowsVersionEngine` cross-checks 5 independent sources instead of trusting the Registry alone:
1. `RtlGetVersion` (`ntdll.dll`)
2. `KUSER_SHARED_DATA` (`0x7FFE0260` `NtBuildNumber`, `0x7FFE026C`, `0x7FFE0270`)
3. Signed on-disk `%SystemRoot%\System32\ntoskrnl.exe` `VS_FIXEDFILEINFO`
4. Signed on-disk `%SystemRoot%\System32\ntdll.dll` `VS_FIXEDFILEINFO`
5. `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\CurrentBuildNumber` + `\Device\WinVerPatch` / `HyVEarlyPatch` service check

Normal Microsoft enablement-package deltas (e.g., `ntoskrnl=19041` vs `rtl=19045`, `ntoskrnl=22621` vs `rtl=22631`, `ntoskrnl=26100` vs `rtl=26200`, delta `<= 150`) are accepted without false positives, while cross-generation build spoofing (e.g., patching Windows 10 `19045` to report `26200`) is detected and enforced against the lowest verified binary build.
