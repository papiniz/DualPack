# DualPack — Protection Preset Format (`schema_version = 1`)

## Built-in Presets
1. `Development` — Audit-only diagnostics, debugger allowed, no blocking.
2. `Standard Protection` — Enforced integrity, per-user single instance, Win10 22H2+ with anti-spoofing.
3. `Strict Integrity` — Enforced memory integrity, SHA-256/384/512, 5s periodic runtime monitoring, anti-debugger.
4. `Enterprise Policy` — TPM 2.0 & Secure Boot required, HVCI optional, Win11 22H2+, anti-sandbox & internet required.
5. `Compatibility First` — Win10 1809+ warning-only, unlimited instances, audit integrity.

## Persistence & Validation Rules
- User presets are stored as `*.dppreset.json` under `%LOCALAPPDATA%\DualPack\presets\`.
- Import size is capped at **512 KiB**.
- `ProtectionPreset::fromJsonStrict` rejects unknown fields, invalid enum names, out-of-range numbers, and contradictory platform rules (`enabled=false, required=true`).
- Both `exportPresetToFile` and `importPresetFromFile` strip all webhook URL secrets (`encrypted_url_b64`, `sealed_url`).
- `PresetManager::compareConfigs` produces a recursive field-by-field diff (`fieldPath`, `leftValue`, `rightValue`).
