# DualPack — Webhook Center & Placeholder Engine

## Providers
- **Discord** (`discord`): Native Embed JSON payload.
- **Slack** (`slack`): Block Kit (`mrkdwn` section) JSON payload.
- **Microsoft Teams** (`teams`): Adaptive Card v1.4 JSON payload.
- **Generic HTTP** (`generic`): Structured JSON or custom rendered JSON template.

## Security & Secret Lifecycle
- **At-Rest Encryption:** Builder-side webhook URLs are encrypted via Windows DPAPI (`CryptProtectData`, `CRYPTPROTECT_UI_FORBIDDEN`, 16-byte random entropy per URL). When bundled into a standalone EXE, URLs are sealed inside the AES-256-GCM encrypted `PackageManifest` (per-build DEK).
- **Zero Plaintext Leakage:** URLs are decrypted into RAII `SecureBuffer` only during WinHTTP send and wiped immediately. Logs and delivery history never contain plaintext URLs; `WebhookSecurity::redactUrlForLogs` strips paths/tokens.
- **Export Isolation:** Preset export/import strips all webhook URLs so secrets never transfer across machines.
- **HTTPS & SSRF Protection:** By default (`block_private_networks = true`), non-HTTPS URLs and localhost/loopback (`127.0.0.0/8`, `::1`), RFC1918 (`10/8`, `172.16/12`, `192.168/16`), and link-local (`169.254/16`) destinations are blocked. TLS validation is never disabled.

## Delivery Engine & Bootstrap Launch-Failure Reporting
- `WebhookDeliveryEngine` uses a non-blocking background worker queue (max 128 items), configurable retries (0..5) with exponential backoff, per-endpoint rate limiting (`rate_limit_per_min`), and cooldown deduplication (`cooldown_ms`).
- `RuntimeEngine` initializes `WebhookDeliveryEngine` *before* evaluating protection policies so `ApplicationLaunchFailed` and `ProtectionViolation` events are delivered by the bootstrap launcher even when payloads never start.

## Placeholder System (`PlaceholderEngine`)
Supports 43 validated placeholders (`{app_name}`, `{app_version}`, `{app_id}`, `{user}`, `{username}`, `{computer}`, `{hostname}`, `{os}`, `{os_version}`, `{os_build}`, `{architecture}`, `{time}`, `{date}`, `{timezone}`, `{timestamp}`, `{uptime}`, `{session_id}`, `{instance_id}`, `{instance_count}`, `{status}`, `{event}`, `{event_id}`, `{detections}`, `{detection_count}`, `{detection_category}`, `{confidence}`, `{integrity_status}`, `{integrity_algorithm}`, `{module}`, `{module_version}`, `{failure_reason}`, `{policy}`, `{preset}`, `{hvci}`, `{tpm}`, `{secure_boot}`, `{iommu}`, `{vbs}`, `{webhook_name}`, `{elapsed_time}`, `{build_id}`, `{signature_status}`, `{blacklist_match}`). Unknown placeholders are strictly rejected before delivery.
