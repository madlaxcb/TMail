# Tmail

[English](README.md) | [简体中文](README.zh-CN.md)

**Tmail** is a privacy-first, encrypted native desktop email client written in Rust for **Windows 10/11** and **Linux (X11 / Wayland)**.  
It isolates untrusted HTML/MIME/PDF parsing inside a zero-network, zero-write OS sandbox subprocess, encrypts all local mail and PIM data at rest with **SQLCipher 4**, and makes every non-mail network request explicit and auditable.

---

## Screenshots

| | |
| :---: | :---: |
| ![Main window](assets/screenshots/main-window.png) | ![Dark theme](assets/screenshots/main-window-dark.png) |
| Three-pane main window with the reader pane | Dark theme |
| ![Compose](assets/screenshots/compose.png) | ![Security Center](assets/screenshots/security-center.png) |
| Compose with Markdown preview and autosaved drafts | Security & Privacy Center with a quarantined attachment |
| ![Calendar](assets/screenshots/calendar.png) | ![Tasks](assets/screenshots/tasks.png) |
| Calendar | Tasks |
| ![Contacts](assets/screenshots/contacts.png) | ![Settings](assets/screenshots/settings-accounts.png) |
| Contacts | Settings: vault, accounts, proxy and DNS |
| ![Settings](assets/screenshots/settings-antivirus-filters.png) | ![Settings](assets/screenshots/settings-privacy-notifications.png) |
| Settings: antivirus, aliases, filter rules and appearance | Settings: shortcuts, outbound privacy and notifications |

*The UI is fully bilingual (English / Simplified Chinese); the screenshots show the Simplified Chinese UI.*

---

## Security & Privacy Architecture

- **Zero-Egress-by-Default & Outbound Ledger**: No telemetry, no remote avatars/favicons/BIMI, no background update checks by default. Every outbound request is categorized into a 5-category ledger (`ImapSmtp`, `OAuth2`, `RemoteImageProxy`, `ManualDkimDns`, `ManualUpdateCheck`) inspectable in the Security Center.
- **OS-Sandboxed Content Worker (`tmail-content-worker`)**:
  - **Linux**: Landlock LSM + Seccomp-BPF + `close_range` + read-only sealed `memfd` shared memory.
  - **Windows**: AppContainer + Restricted Job Object + explicit handle inheritance allowlist.
  - **Fail-Closed**: If OS sandbox enforcement is unavailable, HTML/PDF rendering refuses to run and falls back safely to the Stage-1 plain-text escape hatch.
- **CPU Tiled HTML Renderer (Blitz + Vello CPU)**: Sanitizes HTML/CSS with strict whitelists (zero JavaScript, zero `<iframe>`, zero `<svg>` execution, zero overlay positioning), rasterizes into `512 px` CPU bitmap tiles, and renders text selection and `Ctrl+F` highlights as UI overlays without re-rasterizing.
- **Encrypted Local Vault**: SQLCipher 4 databases (metadata + per-account tiered small-blob stores with deflate `TMBL2` AEAD frames and 256-bucket large-object files) backed by either your OS Keyring (`DPAPI` / `Secret Service`) or an Argon2id (`64 MiB`) Master Password with HKDF-SHA256 domain-separated keys and `Zeroizing` key material.
- **Anti-TOCTOU Privacy Image Proxy**: Remote images are blocked by default. When explicitly allowed (once or via composite `(sender, origin)` whitelist), the host proxy strips `Cookie`/`Referer`/`Authorization` and tracking parameters, resolves DNS per redirect hop while rejecting private/loopback/CGNAT/metadata IPs, connects directly to validated IPs, and re-encodes images into clean passive PNGs.
- **Honest Attachment & Link Protection**:
  - Real-URL hover bubble (strips `user:pass@`, highlights eTLD+1, shows Punycode on homograph domains) + click confirmation dialog.
  - Archive/macro/Bidi-override inspection, quarantine vault, Windows Defender/AMSI integration, and optional on-demand portable **ClamAV** CLI scanning (never exaggerates "OS real-time protection" as a per-file clean scan receipt).

---

## Features

- **Multi-Account Mail**: Unified Inbox & per-account folder trees, IMAP4rev1 (windowed sync + `IDLE`), SMTP (configurable undo-send delay, optional UTC `Date`, `X-Mailer` stripping, image EXIF stripping), JMAP, OAuth2 PKCE, and App Passwords.
- **Account & Mail Migration**: Import accounts, credentials, and mail from Thunderbird profiles/ZIP (`prefs.js`, `key4.db`, `logins.json`), Foxmail, `.eml`, and `.mbox`.
- **Privacy Networking**: Global HTTP & SOCKS5 proxy with domain/wildcard/IP/CIDR bypass whitelist; Custom DNS over UDP/TCP, **DoH** (DNS-over-HTTPS), and **DoT** (DNS-over-TLS).
- **End-to-End Encryption**: Built-in **OpenPGP** (X25519 + Ed25519 + ChaCha20-Poly1305) and **S/MIME 4.0** key/certificate management, signing, decryption, and post-decryption attachment re-scanning.
- **Encrypted Local PIM (100% Offline)**:
  - **Calendar**: Month grid with watermark dates, year/month quick picker, recurrence, local reminders, and RFC 5545 `.ics` import/export.
  - **Tasks**: Status & priority filters, due/overdue tracking, local reminders, and one-click "Email → Task".
  - **Contacts**: Alphabetical list, local avatars, PGP/S/MIME key status indicator, batch selection (group email, export `.vcf`, batch delete), and vCard 3.0/4.0 `.vcf` import/export.
- **Native Desktop Experience**:
  - Hardware-accelerated **GPUI** UI with Light / Dark / System / High-Contrast themes, single-base corner radius, 90%–150% UI zoom, and full **English / Simplified Chinese** bilingual interface.
  - Window geometry memory (remember size/position/maximized or always start maximized, multi-monitor safe).
  - Clickable desktop new-mail notifications (restores window, opens email, marks as read), fullscreen sound-only mode, Windows taskbar unread overlay badge, and Command Palette (`Ctrl+K`).
- **Signed Releases & Updates**: Ed25519 `minisign` signatures, SHA-256 verification, strict `release_seq` anti-downgrade checks, and CycloneDX 1.5 SBOM.

---

## Workspace Architecture

| Path | Responsibility |
| :--- | :--- |
| `apps/desktop` | Primary GPUI desktop shell, reader, composer, settings, Security Center, and PIM views |
| `apps/content-worker` | Zero-network, zero-write OS-sandboxed MIME/HTML/PDF parsing & CPU tile rasterizer |
| `apps/desktop-iced` | Pure-CPU Iced fallback frontend (currently shelved / excluded from default release packages) |
| `crates/mail-core` | Domain models, design tokens, IPC schemas, JWZ threading, shortcuts, i18n (`UiLanguage`), calendar math |
| `crates/mail-storage` | SQLCipher 4 encrypted DBs (metadata + tiered small-blob stores), CJK FTS5 search, `TMBL2` compressed AEAD blob store, credential sealing |
| `crates/mail-protocol` | IMAP/SMTP/JMAP, OAuth2 PKCE, DoH/DoT/Proxy transport, Privacy Image Proxy, DKIM/Auth-Results, Thunderbird/PIM importers, Minisign updater |
| `crates/mail-renderer` | Streaming HTML pre-scanner, `ammonia` + `cssparser` sanitizers, Blitz layout & Vello CPU tile pipeline, PDF preview |
| `crates/mail-security` | OpenPGP, S/MIME 4.0, anti-phishing heuristics, archive/macro guard, Bayesian spam filter, AV scanner adapters |
| `crates/mail-platform` | OS sandboxing (Landlock/Seccomp, Windows AppContainer/Job), Keyring/DPAPI, taskbar badge, clickable notifications |
| `crates/mail-app-host` | Vault bridge coordinating storage, protocol sync, worker supervision, and security workflows |
| `design/tokens.toml` | Single source of truth for color palettes, spacing, and derived corner radii |

---

## Building & Testing

### Prerequisites
- Rust toolchain (stable 2021 edition; workspace uses locked `Cargo.lock`)
- Linux build dependencies: Vulkan / Wayland / X11 / Fontconfig / FreeType / D-Bus / ALSA / SQLCipher C build tools (or use `scripts/build-linux-docker.sh` / `scripts/build-win-docker.sh` for reproducible containerized builds)

### Common Commands
```bash
# Run workspace policy & supply-chain CI checks
bash scripts/ci-checks.sh

# Lint & test the entire workspace
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked

# Build release binaries (desktop + sandboxed content worker)
cargo build --release --locked -p tmail-desktop -p tmail-content-worker
```

---

## License

Tmail's original source code and assets are licensed under **MIT + NO CLAUDE License (`MITNC-1.0` / `LicenseRef-MITNC-1.0`)**.  
See [LICENSE](LICENSE) for full terms and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for upstream open-source library licenses (`Apache-2.0`, `MIT`, `MPL-2.0`, `BSD-3-Clause`, `ISC`, etc.).
