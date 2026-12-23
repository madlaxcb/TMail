# Third-Party Notices & Open-Source Licenses

Tmail's original source code is licensed under **MITNC-1.0** (`LicenseRef-MITNC-1.0`, see [LICENSE](LICENSE)).  
All third-party libraries, vendored upstream packages, icons, and optional runtime tools retain their own respective upstream licenses and are **not** relicensed under MITNC-1.0.

Complete per-version package hashes and SPDX expressions are also shipped with every release in the CycloneDX 1.5 SBOM (`tmail-v<version>-sbom.cdx.json`) generated from `Cargo.lock` (`1,063` total workspace & transitive packages: `10` workspace crates + `1,053` external/vendored crates; `0` AGPL, `0` GPL-only, `0` LGPL-only, `0` `aws-lc`).

---

## 1. Vendored Upstream Code in This Repository

- **`third_party/gpui-pre-windows` (`0.3.14`)**
  - **License**: `Apache-2.0` (see [third_party/gpui-pre-windows/LICENSE-APACHE](third_party/gpui-pre-windows/LICENSE-APACHE)).
  - **Upstream**: Derived from Zed Industries' GPUI Windows platform crate (`gpui` / `gpui-pre-windows`). Local modifications for Tmail Windows builds remain under `Apache-2.0` per Apache-2.0 Section 4.

---

## 2. File-Level Weak-Copyleft Crates (`MPL-2.0`)

Pursuant to **Mozilla Public License 2.0 (MPL-2.0) Sections 3.2 & 3.3 ("Distribution of a Larger Work")**, the following unmodified crates remain licensed under **MPL-2.0**. Their complete upstream source code is publicly available on [crates.io](https://crates.io/) at the exact versions pinned in [Cargo.lock](Cargo.lock):

| Crate | Version | License |
| :--- | :--- | :--- |
| `app_units` | `0.7.8` | `MPL-2.0` |
| `cbindgen` | `0.28.0` | `MPL-2.0` (build-time) |
| `cssparser` | `0.38.0` | `MPL-2.0` |
| `cssparser-macros` | `0.7.1` | `MPL-2.0` |
| `dtoa-short` | `0.3.5` | `MPL-2.0` |
| `dwrote` | `0.11.5` | `MPL-2.0` |
| `option-ext` | `0.2.0` | `MPL-2.0` |
| `selectors` | `0.43.0` | `MPL-2.0` |
| `stylo` | `0.25.0` | `MPL-2.0` |
| `stylo_atoms` | `0.25.0` | `MPL-2.0` |
| `stylo_derive` | `0.25.0` | `MPL-2.0` |
| `stylo_dom` | `0.25.0` | `MPL-2.0` |
| `stylo_static_prefs` | `0.25.0` | `MPL-2.0` |
| `stylo_traits` | `0.25.0` | `MPL-2.0` |
| `to_shmem` | `0.8.0` | `MPL-2.0` |
| `to_shmem_derive` | `0.3.0` | `MPL-2.0` |
| `uluru` | `3.1.0` | `MPL-2.0` |

---

## 3. Dual / Multi-Licensed Crates (Permissive Alternative Elected)

For transitive dependencies offering an `OR` choice between permissive and copyleft terms, Tmail elects the permissive license option:

| Crate | Version | Upstream Expression | Elected License |
| :--- | :--- | :--- | :--- |
| `self_cell` | `1.3.0` | `Apache-2.0 OR GPL-2.0-only` | `Apache-2.0` |
| `r-efi` | `5.3.0`, `7.2.0` | `MIT OR Apache-2.0 OR LGPL-2.1-or-later` | `MIT` / `Apache-2.0` |
| `stylo_taffy` | `0.3.0-beta.7` | `MIT OR Apache-2.0 OR MPL-2.0` | `MIT` / `Apache-2.0` |

---

## 4. Notable Permissive & Compound-Licensed Dependencies

- **SQLCipher / SQLite / LibTomCrypt** (`sqlcipher-src@421.0.0+sqlcipher-4.21.0-sqlite-3.54.1-libtomcrypt-1.18.2`): `MIT AND BSD-3-Clause AND blessing AND WTFPL` (Zetetic LLC SQLCipher BSD-3-Clause, SQLite Public Domain/blessing, LibTomCrypt WTFPL).
- **ring** (`ring@0.17.14`): `Apache-2.0 AND ISC` (contains portions derived from BoringSSL / OpenSSL; original notices preserved per upstream `LICENSE`).
- **GPUI & GPUI Component** (`gpui-pre@0.3.14`, `gpui-pre-platform@0.3.14`, `gpui-component@0.11.0`): `Apache-2.0`.
- **Blitz HTML/Layout/Paint** (`blitz-dom`, `blitz-html`, `blitz-paint`, `blitz-traits` `0.3.0-beta.7`): `MIT OR Apache-2.0`.
- **Rustls & Ecosystem** (`rustls@0.23`, `rustls-platform-verifier@0.7`, `rustls-pki-types@1`, `rcgen@0.14`): `Apache-2.0 OR ISC OR MIT` / `MIT OR Apache-2.0`.
- **Mail & Security Crates** (`mail-parser@0.11.9`, `html5ever`, `ammonia`, `argon2`, `chacha20poly1305`, `hkdf`, `sha2`, `zeroize`, `oo7`, `seccompiler`, `landlock`): `MIT`, `Apache-2.0`, `MIT OR Apache-2.0`, or `BSD-3-Clause`.
- **Unicode Tables & Encoding** (`encoding_rs@0.8.44`: `(Apache-2.0 OR MIT) AND BSD-3-Clause`; `unicode-*` / `icu_*`: `Unicode-3.0` / `(MIT OR Apache-2.0) AND Unicode-3.0`).
- **Other Permissive Licenses** across transitive dependencies: `MIT`, `Apache-2.0`, `Apache-2.0 WITH LLVM-exception`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Zlib`, `BSL-1.0`, `0BSD`, `Unlicense`, `CC0-1.0`, `MIT-0`, `CDLA-Permissive-2.0`, and `NCSA` (`libfuzzer-sys`, dev/fuzz only).

---

## 5. Embedded Icons & Optional Runtime Tools

- **UI Icons** (`apps/desktop/src/icons.rs`): Inline SVG paths adapted from [Lucide](https://lucide.dev/), licensed under the **ISC License**.
- **Optional Portable ClamAV** (`crates/mail-protocol/src/clamav_installer.rs`): ClamAV is licensed under **GPL-2.0** (Cisco Talos). Tmail **does not bundle, link, or distribute ClamAV**. If a user explicitly initiates installation in Settings, Tmail downloads the official Cisco-Talos Windows release directly and invokes `clamscan.exe` / `freshclam.exe` strictly as separate CLI subprocesses.
