# Security Policy

## Architecture Overview

GlassOTP is built for on-device secret storage with zero third-party runtime dependencies and zero analytics or telemetry:

- **Vault Storage:** Accounts and seeds are stored inside Apple's Data Protection Keychain (`kSecUseDataProtectionKeychain`) scoped to the shared Keychain access group (`$(AppIdentifierPrefix)com.robinvivant.glassotp.shared`) and coordinated via fail-closed POSIX `flock` across iOS app and widget processes. When iCloud Keychain sync is enabled, a `ThisDeviceOnly` local replica (`local-replica-v1`) reconciles concurrent multi-device writes alongside ID-retained deletion tombstones and integer-millisecond ISO-8601 timestamps; if an unreadable `local-replica-v1` is replaced while a readable cloud or local vault is available, its raw bytes are archived into content-addressed `ThisDeviceOnly` quarantine items (`local-replica-quarantine-v1.<hash>`, retaining up to the 3 most recent distinct payloads and deleting older slots) before rebuilding the replica. Advance a given HOTP counter on one device at a time when syncing across iPhone and Mac. Disabling iCloud sync with cloud deletion writes a logical-generation synchronizable empty retirement record (`cloudRetiredAtMillis` / `cloudSyncGenerationMillis`) to `primary-vault-v1` and deletes decodable `local-replica-v1` so devices running GlassOTP 1.2 or later switch to `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` local storage with the vault they last loaded (update and open all peers before deleting the iCloud copy).
- **On-Device Imports & Backups:** All TOTP/HOTP generation, QR decoding, and backup encryption/decryption (Aegis, 2FAS, OTP Auth, Authenticator Pro legacy, and `.glassotp` `GLOTP2` using 64 MiB `scrypt` + AES-256-GCM with an 8-character passphrase minimum and backward-compatible `GLOTP1` `RNCryptor v3` decode) run locally on your device. OTP secrets never leave the device except via Apple iCloud Keychain when sync is enabled by the user.
- **Lock Screen & App Lock:** Biometric/passcode app lock fails closed, checks device authentication availability to enable and requires device-owner authentication to disable, shields modal sheets with a dedicated overlay window, and gates Home and Lock Screen widgets by keeping masked codes locked and opening GlassOTP for authentication instead of running background reveal/copy intents; when App Lock is off, interactive Lock Screen widget copy and reveal actions enforce device authentication (`IntentAuthenticationPolicy.requiresAuthentication`) and `.privacySensitive()` redaction.
- **Network Requests (Optional):** The only outbound network requests GlassOTP makes are explicit user-triggered favicon lookups (`BrandLogoFetcher`) via Google Favicons (`www.google.com/s2/favicons`) for explicit custom domains or public issuer hostnames (no email-domain or heuristic domain guessing), with HTTPS port-443 redirect validation limited to Google hosts, a 3-redirect cap, and a streaming 512 KiB size limit.
- **Agent Access (macOS, off by default):** When enabled, the menu bar app serves TOTP codes of individually opted-in accounts to local agents through the bundled `glassotp-mcp` over a Unix domain socket only (`~/Library/Application Support/GlassOTP/Agent/agent.sock`, directory `0700`, socket `0600`, no network listener). Peers whose effective uid differs from the app's are refused before their request is read. At most one code per account per 30-second window is served and an account's window is never served twice, also across app restarts (a window whose code was copied in the app or through Shortcuts counts as used). Codes go to new `0600` files under the per-user temporary directory by default and are deleted 60 seconds after expiry. Every request is logged without codes or secrets to `~/Library/Logs/GlassOTP/agent-access.log`; a code is withheld when its log entry cannot be written. The log is a record for you, not tamper evidence: processes of the same user can edit it. The opt-in and kill switch are stored in a `ThisDeviceOnly` Data Protection Keychain item in the app's access group, so another process of the same user cannot enable access. Any process running as the same user can request codes of opted-in accounts while access is on; enable only accounts you accept that for.
- **Agent Access on Linux (`Linux/`, installed separately):** A systemd service under its own user holds only the accounts enrolled on that machine, encrypted to its TPM. Processes of the installing user can request codes with the same one-per-window rule, and cannot read the keys or edit the log. Root, and members of root-equivalent groups such as `docker` and `lxd`, can. See `Linux/README.md`.
- **Same-user processes and the `glassotp://` URL scheme (macOS):** Separately from Agent Access, opening `glassotp://account/<id>` (the link widgets use) copies that account's code to the clipboard for any account, without the Agent Access opt-in, log or rate limit. A process running as your user can open such a link and read the clipboard if it knows the account id. Agent Access does not change this; treat same-user processes you do not trust as able to read codes.
- **Clipboard Hygiene:** Universal Clipboard handoff expires after 2 minutes when enabled, local widget/app copies expire after 60 seconds, and macOS copies tag `ConcealedType` / `TransientType` and auto-clear after 60 seconds.

## Supported Versions

Security fixes are applied on the latest release branch (`main`):

| Version | Supported |
|---|---|
| `1.3.x` | Yes |
| `< 1.3.0` | No (upgrade to latest) |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities, cryptographic weaknesses, or Keychain/backup bypasses.

Instead, report vulnerabilities privately:

1. Use **GitHub Security Advisories** (`Security` -> `Advisories` -> `Report a vulnerability` on this repository).
2. Include a clear description of the affected component, steps to reproduce (without sharing personal OTP secrets), and potential impact.

I aim to acknowledge reports within 72 hours and coordinate a fix before public disclosure.
