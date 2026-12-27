# Tmail

[English](README.md) | [简体中文](README.zh-CN.md)

**Tmail** 是一款基于 Rust 构建的隐私优先加密桌面邮件客户端，支持 **Windows 10/11** 与 **Linux（X11 / Wayland）**。  
所有不可信 HTML / MIME / PDF 均在**零网络、零写入的操作系统沙箱子进程**中解析与光栅化，本地邮件与个人数据全部采用 **SQLCipher 4** 静态加密存储，所有非邮件网络请求均显式可审计。

---

## 软件截图

| | |
| :---: | :---: |
| ![主窗口](assets/screenshots/main-window.png) | ![深色主题](assets/screenshots/main-window-dark.png) |
| 三栏主窗口与阅读面板 | 深色主题 |
| ![写信](assets/screenshots/compose.png) | ![安全中心](assets/screenshots/security-center.png) |
| 写信：Markdown 实时预览与草稿自动保存 | 安全与隐私中心：恶意附件隔离 |
| ![日历](assets/screenshots/calendar.png) | ![任务](assets/screenshots/tasks.png) |
| 日历 | 任务 |
| ![通讯录](assets/screenshots/contacts.png) | ![设置](assets/screenshots/settings-accounts.png) |
| 通讯录 | 设置：保险库、账户、代理与 DNS |
| ![设置](assets/screenshots/settings-antivirus-filters.png) | ![设置](assets/screenshots/settings-privacy-notifications.png) |
| 设置：杀毒、别名、过滤规则与外观 | 设置：快捷键、外发隐私与通知 |

*界面完整支持中英双语；截图为简体中文界面。*

---

## 安全与隐私架构

- **默认零外联 & 外联账本**：零遥测、零远程头像 / Favicon / BIMI、默认不静默检查更新。所有外部请求均按 5 类外联账本（`ImapSmtp`、`OAuth2`、`RemoteImageProxy`、`ManualDkimDns`、`ManualUpdateCheck`）记录，可在安全中心随时审计。
- **操作系统沙箱渲染 Worker（`tmail-content-worker`）**：
  - **Linux**：Landlock LSM + Seccomp-BPF + `close_range` + 只读密封 `memfd` 共享内存。
  - **Windows**：AppContainer + 受限 Job Object + 显式句柄继承白名单。
  - **Fail-Closed 机制**：若宿主机无法强制启用沙箱，立即拒绝 HTML / PDF 渲染并安全降级至阶段 1 纯文本逃生舱。
- **CPU 瓦片安全渲染管线（Blitz + Vello CPU）**：严格白名单清洗 HTML / CSS（禁用 JavaScript、`<iframe>`、`<svg>` 执行与覆盖层定位），光栅化为 `512 px` 位图瓦片；文本选区与 `Ctrl+F` 页内查找均在主进程 UI 叠层绘制，不触发瓦片重绘。
- **本地加密保险库**：SQLCipher 4 加密库（元数据主库 + 按账户分级小对象库，结合 `flate2` 压缩 `TMBL2` AEAD 帧与 256 路两级大文件分桶），支持操作系统钥匙串（Windows DPAPI / Linux Secret Service）或 Argon2id（`64 MiB`）主密码保护，密钥经 HKDF-SHA256 域分离并全程 `Zeroizing` 擦除。
- **防 DNS 重绑定隐私图片代理**：默认拦截所有远程图片。仅当用户单次放行或加入 `(发件人, 图片源)` 复合白名单时，主进程隐私代理剥离 `Cookie`/`Referer`/`Authorization` 与追踪参数、每跳解析并拒绝私网/回环/CGNAT/元数据 IP、固定已校验 IP 建连，并重编码为纯被动 PNG 后送入渲染器。
- **诚实附件扫描与防钓鱼保护**：
  - 链接悬停真链气泡（剥离 `user:pass@`、高亮 eTLD+1、同形字域名强制显示 Punycode）+ 点击二次确认框。
  - 嵌套压缩包/宏文件/Bidi 双向字符检测、隔离区管理、Windows Defender / AMSI 集成，以及可选的便携版 **ClamAV** 本地 CLI 扫描（严格区分「系统实时防护存在」与「逐文件引擎无检出回执」）。

---

## 核心功能

- **多账户邮件**：统一收件箱与分账户文件夹树；IMAP4rev1（窗口化拉取 + `IDLE` 推送）、SMTP（可配置延时撤销发送、可选 UTC 时间、剥离 `X-Mailer` 与图片 EXIF）、JMAP、OAuth2 PKCE 与应用专用密码。
- **平滑迁移导入**：支持从 Thunderbird 配置目录 / ZIP（含 `prefs.js`、`key4.db`、`logins.json` 账户密码迁移）、Foxmail、`.eml` 与 `.mbox` 导入。
- **隐私网络设置**：全局 HTTP / SOCKS5 代理（支持域名、通配符、IP 与 CIDR 绕过白名单）；自定义 UDP/TCP DNS、**DoH**（DNS-over-HTTPS）与 **DoT**（DNS-over-TLS）。
- **端到端加密**：内置 **OpenPGP**（X25519 + Ed25519 + ChaCha20-Poly1305）与 **S/MIME 4.0** 密钥/证书管理、签名验签、解密及解密后附件复扫。
- **离线加密 PIM 工作区（零外联）**：
  - **日历**：月历视图（大字水印日期 + 年月快选卡）、重复规则、本地提醒、标准 `.ics` 导入导出。
  - **任务待办**：多维筛选、逾期与优先级管理、本地提醒、邮件一键「转为待办 / 转为日程」。
  - **联系人**：首字母分组、本地头像、PGP/S/MIME 密钥状态、多选批量管理（群发邮件、导出选中 `.vcf`、两步确认批量删除）与 vCard 3.0/4.0 `.vcf` 导入导出。
- **原生桌面体验**：
  - **GPUI** 硬件加速界面，支持亮色 / 暗色 / 跟随系统 / 高对比度主题、单一基数圆角、90%–150% 全局缩放与完整**中英文双语**切换。
  - 窗体记忆设置（记住上次关闭时的大小/位置/最大化状态，或每次启动自动最大化，自动防多屏拔除越界）。
  - 新邮件系统提示气泡点击直达邮件并标为已读、全屏仅提示音模式、Windows 任务栏未读数角标与命令面板（`Ctrl+K`）。
- **签名发布与防降级更新**：纯 Rust Ed25519 `minisign` 验签、SHA-256 校验、严格单调 `release_seq` 防降级及 CycloneDX 1.5 SBOM。

---

## 工作区架构

| 路径 | 职责 |
| :--- | :--- |
| `apps/desktop` | 主桌面前端（GPUI 壳层、阅读窗格、写信器、设置页、安全中心、日历/任务/联系人） |
| `apps/content-worker` | 零网络、零写入的 OS 沙箱 Worker（MIME/HTML/PDF 解析与 CPU 瓦片光栅化） |
| `apps/desktop-iced` | 纯 CPU 软件渲染备选前端（当前处于搁置状态，默认不随发行包打包） |
| `crates/mail-core` | 领域模型、设计令牌、IPC 协议、JWZ 线索、快捷键、双语 `UiLanguage` 与日历算法 |
| `crates/mail-storage` | SQLCipher 4 加密库（元数据 + 分级小对象库）、中文 FTS5 搜索、`TMBL2` 压缩 AEAD Blob 存储与凭据密封 |
| `crates/mail-protocol` | IMAP/SMTP/JMAP、OAuth2 PKCE、DoH/DoT/代理传输、隐私远图代理、DKIM/Auth-Results、导入器与签名更新器 |
| `crates/mail-renderer` | 流式 HTML 预扫描、`ammonia` + `cssparser` 清洗、Blitz 排版与 Vello CPU 渲染、PDF 预览 |
| `crates/mail-security` | OpenPGP、S/MIME 4.0、钓鱼启发式、压缩包/宏守卫、本地贝叶斯反垃圾与杀毒引擎适配 |
| `crates/mail-platform` | 跨平台沙箱（Landlock/Seccomp、Windows AppContainer/Job）、钥匙串/DPAPI、任务栏角标与可点击通知 |
| `crates/mail-app-host` | 主机编排层：统一协调加密存储、多账户同步、Worker 监管与安全工作流 |
| `design/tokens.toml` | 色彩、间距与派生圆角令牌的单一事实源 |

---

## 从源码构建与测试

### 环境要求
- Rust 稳定版工具链（2021 edition，依赖锁定于 `Cargo.lock`）
- Linux 构建依赖：Vulkan / Wayland / X11 / Fontconfig / FreeType / D-Bus / ALSA / SQLCipher C 编译依赖（也可使用 `scripts/build-linux-docker.sh` 与 `scripts/build-win-docker.sh` 进行可复现容器化构建）

### 常用命令
```bash
# 运行仓库安全、令牌与供应链策略门禁
bash scripts/ci-checks.sh

# 全工作区静态检查与单元测试
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked

# 构建发行版主程序与沙箱 Worker
cargo build --release --locked -p tmail-desktop -p tmail-content-worker
```

---

## 开源与源码协议

Tmail 原创源码与资产采用 **MIT + NO CLAUDE License（`MITNC-1.0` / `LicenseRef-MITNC-1.0`）** 许可。  
完整条款见 [LICENSE](LICENSE)；所有第三方依赖库沿用各自上游开源协议（`Apache-2.0`、`MIT`、`MPL-2.0`、`BSD-3-Clause`、`ISC` 等），详见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
