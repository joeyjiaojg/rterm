# rterm

一个 **完全开源、无会话/隧道/宏数量限制** 的 MobaXterm 兼容远程工作台框架，纯 Rust 实现（无 Electron、无 WebView、无 OpenSSL、无遥测、无账号、无付费版）。

MobaXterm Home 免费版限制：最多 12 个会话、2 条 SSH 隧道、4 个宏、TFTP/NFS/Cron 最长 360 秒。rterm 的所有存储层与运行时均**不设任何数量或时长上限**。

- 许可证：Apache-2.0（`LICENSE`）
- 仓库：<https://github.com/joeyjiaojg/rterm>

## 一、开源替代方案与 MyXterm 的关系

| 项目 | 语言 / UI | 许可证 | 与 MobaXterm 的差距 |
|---|---|---|---|
| **electerm** | Electron | MIT | 功能覆盖最广，但无内置 X Server，内存较高 |
| **Tabby** | Electron | MIT | 插件生态，SFTP 依赖插件，内存较高 |
| **WindTerm** | C | Apache-2.0（部分源码未公开） | 功能全，但非完全开源；2.7.0 后停更 |
| **MyXterm**（`adramelech/MyXterm`） | Rust + GPUI | Apache-2.0 | 最成熟的 Rust 替代品：v1.0.1，83 个 crate、约 4900 个自动化测试、内置 RDP/VNC、实验性 X Server、macOS/Windows/Linux 安装包与软件源 |
| **rterm**（本项目） | Rust + egui/eframe | Apache-2.0 | 约 1 万行的精简工作台：可库复用的 7 个协议/核心 crate + CLI + GUI，直接读写 `.mxtsessions`；X11 需外部 X Server（VcXsrv/Xpra/XQuartz） |

**为什么没有直接把 MyXterm 的代码搬过来 / 直接基于它改？**

- MyXterm 已是一个成熟产品（约 5000 个文件、声明约 4900 个测试、macOS 签名公证、Homebrew/Scoop/Chocolatey/AUR 分发），体量是本项目的数十倍；在它上面“二次开发”实际上等于直接维护它，而不是维护 rterm。
- rterm 的定位是**可嵌入的库 + 精简 CLI/GUI**（`rterm-core`/`rterm-ssh`/`rterm-sftp`/`rterm-proto` 均可单独作为 crate 复用，CLI 可脚本化），适合作为框架按业务扩展。
- 两者都是 Apache-2.0，法律上可以互相复用（保留版权声明）。rterm 已独立实现核心协议，并对照 TigerVNC/OpenSSH 等参考实现；后续**值得借鉴 MyXterm 的测试用例**，例如 `crates/rfb/tests/handshake.rs` 的“逐字节切分/随机分块不变性”脚本化握手测试、`crates/rfb/fuzz/seeds/*` 语料（`vencrypt-x509plain`、`update-hextile`、`update-regression-inflate-order` 等）以及 `moba-secrets` 的 MobaXterm 密钥兼容测试，用来加固 rterm 的 VNC/MobaXterm 导入路径。
- 如果想要“立刻可用的成品桌面应用”，建议直接用 MyXterm（或 electerm）；如果想要“可控、可嵌入、可脚本化的 Rust 框架”，继续用 rterm。

## 二、架构

```
crates/
├── rterm-core      会话模型、.mxtsessions 双向导入导出、~/.ssh/config 导入、
│                   OpenSSH known_hosts TOFU、Argon2id + AES-256-GCM 凭据库
├── rterm-terminal  vte 解析的 xterm 屏幕（16/256/24-bit 色、滚动缓冲、OSC 52 剪贴板）
├── rterm-ssh       纯 Rust SSH2（russh）：密码/公钥/agent/键盘交互认证、
│                   PTY shell、exec、X11 转发、-L/-R/-D(SOCKS5) 隧道
├── rterm-sftp      自实现 SFTP v3 协议栈（列目录、流式上传下载、重命名、权限等）
├── rterm-local     Windows ConPTY / Unix PTY 本地 Shell、X Server 探测/启动管理（Xauthority）、工具链探测
├── rterm-proto     Telnet（RFC 854 IAC 协商）、Serial（serial2）、
│                   VNC（RFB 3.8 + VeNCrypt/TLS + Tight/ZRLE/Hextile）、
│                   RDP 进程内协议栈（IronRDP）+ 外部客户端启动器
├── rterm-ui        egui/eframe 桌面端：自绘主题、会话树/搜索/右键菜单、多标签终端（选区/复制/回滚）、SFTP 侧栏、VNC/RDP 视图、隧道/宏/设置
└── rterm-cli       clap 命令行前端（二进制名 rterm）：list/add/import/export/exec/shell/tunnel/sftp/macro/x11/telnet/serial/vnc/rdp
```

## 三、构建与运行

需要 Rust 1.85+（edition 2024）。Windows 无 MSVC 时可用 GNU 工具链：

```bash
cargo build --release
cargo test --workspace

# GUI（可选 --open <会话名> 启动后自动打开已保存会话）
cargo run --release -p rterm-ui
cargo run --release -p rterm-ui -- --open vnc-mock

# CLI
cargo run -p rterm -- list
cargo run -p rterm -- import --mxtsessions "MobaXterm Sessions.mxtsessions"
cargo run -p rterm -- exec root@192.168.1.10 "uname -a"
cargo run -p rterm -- tunnel root@192.168.1.10 --local 8080:127.0.0.1:80 --socks 1080
cargo run -p rterm -- sftp ls root@192.168.1.10 /etc
cargo run -p rterm -- export sessions.mxtsessions

# 其它协议
cargo run -p rterm -- x11 --start                       # 启动已安装的 VcXsrv/Xming/Xvfb/xpra/XQuartz
cargo run -p rterm -- telnet 192.168.1.20               # Telnet（IAC 协商、TTYPE/NAWS/ECHO）
cargo run -p rterm -- serial COM3 --baud 115200 --framing 8N1
cargo run -p rterm -- serial --list                     # 枚举本机串口
cargo run -p rterm -- vnc 192.168.1.30:5900 --password secret --screenshot out.ppm
cargo run -p rterm -- rdp win.example --user alice --in-process --screenshot out.ppm
cargo run -p rterm -- rdp win.example --user alice --print-command   # 预览外部 FreeRDP/mstsc 命令
```

首次连接陌生主机会弹出 SHA256 指纹确认框；选择 "Trust & Save" 会写入 OpenSSH 格式的 `known_hosts`。
配置目录默认为 `~/.rterm`；便携模式：在 `rterm-ui.exe` 旁创建 `rterm.portable` 文件，数据保存在同目录 `data/` 下。

### GUI 体验（rterm-ui）

![workspace](docs/screenshots/workspace.png)

- **外观**：统一的深色 slate 主题（`crates/rterm-ui/src/theme.rs`），顶栏（新建会话 / 本地 Shell / Quick connect 输入框 `ssh user@host:22`、`vnc host`、`rdp user@host`、`serial COM3`、`local`）、可折叠/可调宽的会话侧栏、右侧工具栏（Tunnels / Macros / Settings）、底部状态栏。
- **会话管理**：按文件夹分组树（搜索时自动展开全部）、实时过滤、单击选中、双击打开、右键 Connect / Edit… / Duplicate / Delete；"New/Edit session" 表单按协议自动切换默认端口与字段；欢迎页展示最近使用的 6 个会话。
- **终端**：按行合并同色 run 绘制（24-bit/256/16 色、反显、下划线）、光标闪烁与聚焦高亮、鼠标滚轮回滚（带 "lines back" 提示）、拖拽选区（松手自动复制）、双击选词复制、`Ctrl+Shift+C/V` 复制/粘贴、`Ctrl+Shift+=/-` 调整字号；实现 DSR(5/6)/DA 应答回写，ConPTY/PowerShell 不再卡在 `ESC[6n` 导致终端空白。
- **标签页**：协议徽章 + 状态圆点 + 标题 + 关闭按钮，中键关闭，`Ctrl+Tab` 切换；连接失败显示错误卡片和 "Reconnect" 按钮，可一键重连。
- **SFTP 侧栏**：连接后自动列出远端目录、路径栏回车跳转、`↑ Up`、刷新、目录双击进入、文件大小与悬停显示 `ls -l`/修改时间；修复了服务端 `SSH_FX_EOF` 状态导致列目录报错的问题。
- **VNC / RDP**：统一为圆角深色画布 + 顶部信息条（名称/分辨率/操作提示），等比缩放居中，点击聚焦后转发鼠标、滚轮与键盘。
- **快捷键**：`Ctrl+Shift+T` 新建会话、`Ctrl+Shift+W` 关闭标签、`Ctrl+Shift+K` 聚焦搜索、`Ctrl+Tab` 下一个标签、`Ctrl+Shift+=/-` 字号；右上角 `?` 查看内置帮助。
- **Windows 原生窗口行为**：release 版 `rterm-ui.exe` 为 GUI 子系统（`windows_subsystem = "windows"`），双击或从资源管理器启动不会再弹出黑色控制台窗口；本地 Shell（PowerShell / cmd.exe，以及在标签内再运行的 `cmd`）都经 ConPTY 在标签页内运行，不会弹出外部 cmd / Windows Terminal 窗口；在已有终端里执行 `rterm-ui --help/--version` 时通过 `AttachConsole` 照常输出。

无头截图（用于回归检查 UI 状态，输出二进制 PPM）：

```bash
rterm-ui --data-dir <dir> --screenshot-ui out.ppm [--open <会话名>] [--demo new-session|edit|help|panel:macros|search:<q>|select:<id>|collapse|sftp:off|wait:<ms>]
cargo run -p rterm-sftp --example mock_sftp -- --port 2222 --known-hosts <dir>/known_hosts   # 本地 mock SSH/SFTP 服务器，配合截图/联调
python scripts/ui-click-smoke.py [--exe target/release/rterm-ui.exe] [--out dist/ui-smoke]   # Windows 真实鼠标/键盘点击冒烟测试（需 Pillow）
```

## 四、与 MobaXterm 的功能对照

| 功能 | 状态 | 说明 |
|---|---|---|
| 无限会话 / 隧道 / 宏 | 已完成 | 数据模型与存储无任何上限 |
| `.mxtsessions` 导入导出 | 已完成 | `#109#0` / `#98#1` / `#131#8` 等编码、`SubRep` 目录、UTF-16 LE/BE/BOM |
| `~/.ssh/config` 导入 | 已完成 | 含 LocalForward / RemoteForward / DynamicForward / ProxyJump |
| 标签页终端 + xterm-256color | 已完成 | 24-bit 色、滚动缓冲、OSC 52、窗口尺寸同步 |
| 自动 SFTP 侧栏 | 已完成 | 连接后自动打开 `sftp` 子系统并列目录 |
| 本地 Shell / WSL / Git Bash | 已完成 | ConPTY，自动探测本机工具链 |
| SSH 密钥、密码、Agent、2FA | 已完成 | 密钥库 Argon2id + AES-256-GCM |
| X11 转发 | 已完成 | SSH X11 通道 + 外部 X Server 探测与 cookie 读取 |
| X Server 管理 | 已完成（需本机装有 X Server） | `rterm x11 --start` / GUI「Start X server」探测并启动 VcXsrv/Xming/Xvfb/xpra/XQuartz，生成 MIT-MAGIC-COOKIE-1 与二进制 `.Xauthority`；不捆绑 X.org 二进制 |
| Telnet | 已完成 | 纯 Rust RFC 854：IAC 转义、WILL/WONT/DO/DONT、SB/SE（TTYPE、NAWS、ECHO、SGA、BINARY），CLI 与 GUI 均可用 |
| 串口 Serial | 已完成 | `serial2`：端口枚举、波特率、5–8 数据位、N/O/E 校验、1/2 停止位、none/xonxoff/rtscts 流控 |
| VNC | 已完成核心 | 纯 Rust RFB 3.8：Security None、VNC Auth（DES-ECB + 位反转）、**VeNCrypt over TLS**（X509Vnc、X509Plain，rustls + aws-lc-rs）；编码 Raw、CopyRect、Hextile、ZRLE（raw/solid/packed/plain-RLE/palette-RLE）、Tight（copy/fill/**JPEG**/**palette**/**gradient** 过滤器、4 条独立 zlib 流与 reset、compact 长度）；GUI 帧缓冲渲染、指针/键盘输入。不支持颜色映射表与匿名 TLS 子类型 |
| RDP | 已完成（进程内 + 外部回退） | GUI/CLI 默认尝试 **IronRDP 进程内协议栈**（TLS、凭据认证、桌面更新、RGBA 帧缓冲、鼠标/滚轮/扫描码与 Unicode 输入）；用户名缺失或初始化失败时回退到 FreeRDP/`mstsc.exe` 外部启动器 |
| 本地/远程/动态 SOCKS5 转发 | 已完成 | `-L` / `-R` / `-D` 均不限数量 |
| 多机同步输入 / 宏 | 已完成 | 向所有已连接标签广播命令 |
| Zmodem / Trzsz / cron / TFTP | 待实现 | 可在 `rterm-ssh`/`rterm-cli` 上扩展 |

## 五、多平台构建与发布

- **Windows**：`cargo build --release` 生成 `rterm.exe`（CLI，控制台子系统）与 `rterm-ui.exe`（GUI 子系统，无控制台窗口），Release 附件 `rterm-vX.Y.Z-windows-x86_64.zip`。
- **Debian/Ubuntu `.deb`**：`packaging/linux/build-deb.sh`（依赖 `dpkg-deb`，在 GitHub Actions `ubuntu-latest` 上自动构建 `rterm_<version>_amd64.deb`，安装 `/usr/bin/rterm`、`/usr/bin/rterm-ui` 与桌面入口 `/usr/share/applications/rterm.desktop`）。
- **macOS**：GitHub Actions `macos-latest` 上 `cargo build --release` 并打包为 `rterm-vX.Y.Z-macos-arm64.tar.gz`。
- **CI**：`.github/workflows/ci.yml` 在 Ubuntu / Windows / macOS 三平台执行 `cargo test --workspace --locked` 与 `cargo check --all-targets`。
- **发布**：推送 `v*` 标签触发 `.github/workflows/release.yml`，三平台构建并把制品上传到对应的 GitHub Release。

## 六、验证状态

在 Windows 11 + Rust stable GNU 工具链（x86_64-pc-windows-gnu）+ MinGW GCC 15.2 下实测：

- `cargo test --workspace --offline`：**46 个测试全部通过**（rterm-proto 21、rterm-core 8、rterm-local 4、rterm-terminal 4、rterm-ui 3、rterm-ssh 2+1 集成、rterm-sftp 2+1 集成）。
  - rterm-proto：Telnet 协商/转义 + mock TCP 往返；VNC DES 标准向量、Raw/CopyRect、Hextile、ZRLE 五种 subencoding、Tight（copy/palette/gradient/fill/compact 长度、真实 JPEG 帧）、无认证 / VNC Auth / **VeNCrypt X509Vnc 与 X509Plain（真实 rustls 握手，自签测试证书）** / 拒绝仅匿名子类型、`spawn` 帧流与输入回传；Serial 帧格式/流控/枚举；RDP 外部参数与 `.rdp` 文件；**IronRDP 配置构建与垃圾服务器连接失败上报**。
  - rterm-ssh：`tests/mock_ssh_e2e.rs` 启动进程内 russh 服务器，验证真实 SSH 握手、密码认证、`exec` 输出与退出码、PTY shell 读写回显；`prompt_policy_uses_known_hosts_first` 验证已知主机不弹窗、密钥变更拒绝。
  - rterm-local：Xauthority 二进制编码/解析往返、DISPLAY 端口换算、无 X Server 时的明确报错；`spawn_async_roundtrip` 真实启动 `cmd.exe`（Windows）/`/bin/sh`（Unix），应答 ConPTY 的 `ESC[6n` 光标查询并校验命令回显。
  - rterm-terminal：DSR 5/6 与 DA1 应答（`TerminalEvent::Reply`）、resize 保留内容、滚动缓冲与 OSC 52。
  - rterm-sftp：`tests/mock_sftp.rs` 通过 `examples/mock_sftp.rs` 启动进程内 SSH+SFTP 服务器，验证真实握手、密码认证、`realpath`、`list_dir` 分页直到 `SSH_FX_EOF`、属性解析。
  - rterm-ui：Quick connect 解析、大小/筛选/时间格式化、跨行选区文本提取；并通过 `--screenshot-ui` + `--demo` 对欢迎页/会话树/新建会话/帮助/宏/设置/本地 PowerShell/SSH+SFTP/连接失败等界面截图逐项目视检查（`docs/screenshots/`）。
- GUI 协议级交互验证：本地 PowerShell（ConPTY，真实输出带颜色的 banner 与提示符）、本地 `mock_sftp` 服务器（SSH 认证 → 彩色 shell banner → 自动 SFTP 列出 7 个条目）、连接失败错误卡片与 Reconnect 均已截图确认；欢迎页、会话树（文件夹分组/搜索过滤）、新建会话窗口、快捷键帮助、Macros/Settings 面板均截图确认。VNC/RDP 的 GUI 帧缓冲仅验证了连接中状态与统一画布样式；**进程内 RDP 未对真实 RDP 服务器验证**。
- **真实点击/键入验证（Win32 输入注入，非状态注入）**：`scripts/ui-click-smoke.py` 用 `SetCursorPos` + `mouse_event` + `keybd_event` 驱动 release 版 `rterm-ui.exe`，并以 40 ms 间隔轮询全部顶层窗口做前后对比，结果全部通过：
  - `rterm-ui.exe` 启动后不拥有任何控制台类窗口（即使带 `CREATE_NEW_CONSOLE` 启动，模拟 CUI 程序被资源管理器拉起的情形）；
  - 点击顶栏 `Local shell` → 标签内出现 PowerShell（子进程 `conhost.exe` + `powershell.exe`），期间**新增顶层窗口 0 个**；
  - 在 PowerShell 标签内键入 `cmd` → `cmd.exe` 作为 ConPTY 子进程运行在同一标签内，新增顶层窗口 0 个；
  - Quick connect 输入 `local cmd.exe` → 新开 `cmd.exe` 标签（独立 ConPTY），键入 `echo rterm-cmd-ok` 有正常回显，新增顶层窗口 0 个；点击标签 `✕` 关闭后回到 PowerShell 标签。
  - 另用同等方式验证：终端内键入 `echo rterm-click-ok` 回显、`✕` 关闭标签回到欢迎页、双击侧栏会话行打开、`+` 弹出 New session 且 Cancel 关闭、右键菜单（Connect/Edit…/Duplicate/Delete）、Settings 面板、`New session` 取消、侧栏折叠/展开；双击 mock SSH 会话连接后终端键入 `ls` 回显、SFTP 面板双击 `logs/` 进入（路径栏更新为 `/home/deploy/logs`）、`↑ Up` 返回 `/home/deploy`、刷新与单击选中行高亮。
- `cargo build --release --workspace` 成功，生成 `target/release/rterm.exe` 与 `target/release/rterm-ui.exe`（`objdump -p` 确认 GUI 子系统 `00000002 (Windows GUI)`）。

**尚未达成 / 已知差距（如实说明）**：
- 未对真实 RDP 服务器（Windows Server / xrdp）与真实 VNC 服务器（TigerVNC/RealVNC）联调；VeNCrypt/Tight 由程序内 mock 服务器验证。
- 未对真实公网 SSH 主机、真实串口设备做实机联调；GUI 交互验证由 Win32 自动化输入 + 截图目视检查完成，覆盖 Windows 11，不等同于人工验收，macOS/Linux 桌面交互未做点击测试。
- X Server 管理不捆绑 X.org 二进制，需要本机已安装 VcXsrv/Xming/Xvfb/xpra/XQuartz。
- macOS 与 Linux 二进制由 GitHub Actions 构建（本开发机为 Windows，无法本地交叉编译），本地仅验证了 Windows 构建。
- VNC 不支持颜色映射表与 VeNCrypt 匿名 TLS 子类型。

## 七、扩展指南

- 新增协议：在 `rterm-core::session::SessionKind` 增加枚举，在 `rterm-ui::app` 增加连接入口。
- 新增 SFTP 操作：在 `crates/rterm-sftp/src/lib.rs` 增加 SSH_FXP 请求。
- 接入内置 X Server：在 `rterm-local` 捆绑 X Server 实现 `server_channel_open_x11` 的本地监听，即可去掉外部依赖。
- VNC 调试：设置环境变量 `RTERM_VNC_NO_VENCRYPT=1` 可禁用 VeNCrypt 选型。

## 许可证

Apache-2.0。见 `LICENSE`。
