# iHBUT Login

[![CI](https://github.com/fufu2267/ihbut-login/actions/workflows/ci.yml/badge.svg)](https://github.com/fufu2267/ihbut-login/actions/workflows/ci.yml)
[![License: GPL-3.0](https://img.shields.io/badge/license-GPL--3.0-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Windows%2010%20%7C%2011-lightgrey.svg)](#系统要求)
[![Release](https://img.shields.io/github/v/release/fufu2267/ihbut-login)](https://github.com/fufu2267/ihbut-login/releases)

湖北工业大学校园网（深澜 Srun / ePortal）自动认证客户端。Windows 桌面程序，开机自动登录；认证进程成功后退出，发现新版时另由通知进程等待用户操作。

![界面截图](docs/images/screenshot-main.png)

> **非官方工具，与学校网络管理部门无关。** 它只是把「打开浏览器 → 输学号密码 → 点登录」这一串手工操作自动化，**不绕过认证、不修改计费、不共享账号**，能否使用请先确认学校对自建认证客户端的口径。

## 免责声明

- 本项目仅用于**学习网络协议与桌面开发**，按「现状」提供，不附带任何担保。
- 使用者需自行遵守学校校园网管理规定与运营商服务条款。因使用本程序引发的账号异常、网络中断或纪律问题，由使用者自行承担。
- 程序不收集、不上传任何数据。学号、密码、日志全部留在本机，密码以 Windows DPAPI 加密存储。
- 请勿将本程序用于商业分发，也请勿在未获授权的情况下部署到他人设备。

## 它做什么

- **开机自动登录**：计划任务在登录时拉起，探测门户 → 提交认证 → 轮询复核 → 退出。网络就绪后约 2 秒完成；开机瞬间还要等 Wi-Fi 拿到 IP
- **开机更新提示（0.8.0）**：安装版自动登录成功或检测到已在线后，派生独立进程检查新版。同一版本 24 小时内最多请求提示一次；点击通知正文或「查看更新」打开更新界面，由用户确认安装。系统通知设置或免打扰可能阻止通知。0.8.1 使用临时通知副本，避免占用待更新的正式程序；首次打开安装版时迁移旧任务定义。发现新版时通知进程会等待激活或关闭，不再保证整个应用立即退出。
- **手动登录**：图形界面里点一下，已在线时不会重复认证
- **Wi-Fi 巡查**：认证前发现没连上校园网，会尝试自动连接一次
- **一键更新**：顶栏提示有新版本，点一下自动下载、校验、安装并重启
- **可视化日志**：认证每一步都有结构化记录，出问题能直接定位

## 系统要求

- Windows 10 / 11（Windows 7 无法运行）
- WebView2 运行时（Win11 自带，Win10 多数已随 Edge 安装）
- 仅支持 x64

## 安装

从 [Releases](https://github.com/fufu2267/ihbut-login/releases) 下载最新的 `ihbut-login_x.y.z_x64-setup.msi`，双击安装。装在当前用户目录，**不需要管理员权限**。

安装包未做代码签名，SmartScreen 可能提示"未知发布者"，点「更多信息 → 仍要运行」。

> 0.8.46 及更早版本发布的是 NSIS `.exe` 安装包；0.8.47 起改为 perUser MSI，杀软误报从 11 家降到 1 家，卸载时也会一并清理计划任务与开机启动项。

## 使用

1. 连上校园网 Wi-Fi `iHBUT`（或插网线）
2. 打开程序，填学号、密码，选运营商（登录过一次后，密码留空即沿用已保存的）
3. 点「登录」，或在输入框里直接按回车
4. 想让它开机自动登录，把「开机自动登录」开关打开

学号带运营商后缀时（如 `20250000000@cmcc`），下拉框会自动切到对应运营商，提交前后缀会被剥掉；没带后缀时以下拉框为准。选错运营商是认证失败最常见的原因：

| 选项 | 对应 |
|---|---|
| 移动 | `@cmcc` |
| 电信 | `@ctcc` |
| 联通 | `@cucc` |
| 校园网 | 无后缀 |

## 文件位置

| 内容 | 路径 |
|---|---|
| 配置 | `%APPDATA%\iHBUT-Login\config.json` |
| 凭据（DPAPI 加密） | `%LOCALAPPDATA%\iHBUT-Login\.cred` |
| 日志 | `%LOCALAPPDATA%\iHBUT-Login\app.log` |

密码用 Windows DPAPI 以当前用户为作用域加密，换用户或换机器都解不开。程序不联网上传任何数据。

日志里会记录学号、内网 IP 和网卡地址——发出去求助前请自行判断是否需要遮挡。

## 检查更新

程序启动 2.5 秒后会读一次更新源。**默认地址已内置**：

```
https://ihbut-update.pages.dev/version.json
```

所以装好就能用，不需要任何配置。想看自己当前用的是哪个地址，或想换成自己的源，改 `%APPDATA%\iHBUT-Login\config.json`：

```json
"updateUrl": "https://你的地址/version.json"
```

留空字符串则完全不检查更新。

`version.json` 的格式：

```json
{
  "version": "1.0.0",
  "url": "https://你的地址/ihbut-login-1.0.0-x64-setup.msi",
  "mirrors": ["https://备用地址/ihbut-login-1.0.0-x64-setup.msi"],
  "notes": "这一版改了什么",
  "sha256": "安装包的 SHA-256（必填，64 位十六进制）"
}
```

`mirrors` 可选，是安装包的备用下载地址，按顺序尝试，摘要必须与 `sha256` 一致。

只有当 `version` 比当前版本新时，顶栏才会出现蓝色的「有新版本」胶囊。点它：

1. 弹确认框（显示版本号和 `notes`）
2. 点「立即更新」→ 下载到 `%LOCALAPPDATA%\iHBUT-Login\update\`，进度实时显示
3. 校验：大小一致 + 文件头是 PE + 必需的 `sha256` 逐字节比对（0.8.1 起安装包地址及重定向必须使用 HTTPS）
4. 确认框明确提示静默安装与重启；直接启动安装包 `/S /R /UPDATE`（升级保留自启设置）：安装器用 Restart Manager 关掉占用文件的进程（本程序），静默替换后再以当前用户身份重新打开

配置、密码、开机自启全部保留，不需要手动卸载。任何一步失败都会在弹层里红字提示，可直接重试。

`updateUrl` 连不上时静默跳过，只在日志里留一条 `[UPDATE]`，不影响登录。清单本身只有一个来源，拉不到就没有第二处可试；如果担心主源在校园网外不可达，可以在清单里用 `mirrors` 给出安装包的备用下载地址——客户端按顺序尝试，但每个镜像的摘要都必须与 `sha256` 一致。

想手动检查（比如自动检查被网络问题跳过了），点标题旁边的版本号即可。

托管用 Cloudflare Pages、GitHub Releases 或任何静态文件服务都行，只要能通过 HTTPS 取到这个 JSON。

发布者验签代码已提供，但当前尚无经核实的信任公钥，因此默认构建仍使用 HTTPS + SHA256，界面和构建输出明确提示未启用验签。设置构建变量 `IHBUT_UPDATE_PUBLIC_KEY_HEX` 后，客户端必须验证 `version.json.sig` 的 Ed25519 签名，失败不会降级。发布者需使用已有的加密私钥运行 `update-site/sign-manifest.cjs`，具体发布顺序、私钥管理及轮换见 `update-site/上传说明.txt`。这不是 Windows Authenticode 签名。

已保存密码不再返回前端：密码框留空使用后端凭据，输入新密码可修改并在认证成功后保存；更换学号必须重新输入密码。「显示」仅显示本次输入的内容。

## 出错了看哪里

界面右侧「运行记录」就是完整日志，按 `[阶段]` 分段：

| 阶段 | 含义 |
|---|---|
| `START` | 启动参数、版本、开机耗时 |
| `CONFIG` | 读到的配置摘要 |
| `PROBE` | 探测门户的请求与响应 |
| `SESSION` | 从 302 解析出的接入参数 |
| `LOGIN` | 提交认证的响应 |
| `VERIFY` | 轮询复核过程 |
| `DONE` | 最终结果与耗时分解 |

常见情况：

- **「账号或密码不正确」**：先确认密码，再看日志里 `[PROBE]` 那行的 `wlanparameter` 是否为真实 MAC（不是 `00-00-00-00-00-00`）
- **「该账号在线设备已达上限」**：先在其他设备注销，或等空闲会话过期
- **「查询失败，请确认已连接 iHBUT」**：没连上校园网，或门户地址配错了

## 从源码构建

需要 Rust 1.77+、Node.js、MSVC 工具链。

```bash
cd src-tauri
cargo test                     # 141 个单元测试
cd ..

# 发布包：perUser MSI，两步都要跑，不能直接上传 tauri 的默认产物
npx @tauri-apps/cli@2 build --bundles msi
node tools/build-msi.js --out update-site/ihbut-login-<version>-x64-setup.msi
node security-check.cjs
```

`tauri.conf.json` 的 `targets` 仍是 `nsis`：直接 `npx tauri build` 产出的是 NSIS 回退安装器，**不是**线上分发的 MSI。发布只走上面的 `--bundles msi` + `build-msi.js`，后者负责 perMachine → perUser、`ALLUSERS` 属性、自动拉起与安装前关闭旧进程；脚本在写文件前会自检这些关键片段，缺失即失败。

应用版本以 `src-tauri/Cargo.toml` 的 `package.version` 为准，界面、日志、安装包文件名都会跟着变，构建时同步 `Cargo.lock`。本地准备发布包时还需同步 `update-site/version.json` 的版本、安装包地址及实际 SHA-256。

隐藏入口（排障用）：`ihbut-login.exe --self-update` 走与界面按钮完全相同的更新链路，
但不依赖图形界面；`--force-login` 跳过探针直接对本机 IP 发一次登录。

性能与稳定性优化的说明见 [docs/optimization-0.6.md](docs/optimization-0.6.md)。

## 项目结构

```
iHBUT-Login/
├── src-tauri/            # Rust 后端（Tauri 2）
│   ├── src/
│   │   ├── lib.rs        # 命令注册、编排：探针 → 认证 → 复核 → 退出
│   │   ├── eportal.rs    # Dr.COM ePortal 协议：302 解析、RSA 加密、登录/注销/查询
│   │   ├── wifi.rs       # Wi-Fi 巡查：netsh 与原生 WLAN API 两条路径
│   │   ├── autostart.rs  # 计划任务（失败回退 Run 键）
│   │   ├── config.rs     # 配置读写
│   │   ├── credential.rs # DPAPI 加解密
│   │   ├── logx.rs       # 日志落盘、裁剪、脱敏
│   │   └── update_signature.rs  # Ed25519 清单验签
│   ├── tauri.conf.json   # 窗口、CSP、打包配置
│   └── Cargo.toml        # 版本号以此为准
├── ui/                   # 前端（原生 JS，无框架，无构建步骤）
│   ├── index.html
│   ├── app.js            # 状态机、日志视图、更新弹层
│   ├── app.css
│   └── fonts/            # MiSans 字体子集
├── tools/
│   └── build-msi.js      # perMachine → perUser 的 MSI 后处理（发布必跑）
├── proto/                # 协议验证脚本与抓包样本（Python，可独立跑）
│   ├── ihbut_eportal.py
│   └── fixtures/         # 门户响应样本，已脱敏
├── docs/                 # 开发过程、审查报告、误报申诉材料
└── update-site/          # 更新源：version.json 与签名工具的发布说明
```

前端没有 npm 依赖、没有打包器，`ui/` 目录直接就是产物；改完刷新窗口即可，省掉一整层构建链。

## 相关文档

| 文档 | 内容 |
|---|---|
| [docs/开发过程与当前最优方案.md](docs/开发过程与当前最优方案.md) | 从协议验证到 0.8.x 的完整时间线、关键决策与取舍、当前限制 |
| [docs/optimization-0.6.md](docs/optimization-0.6.md) | 开机耗时从 69s 压到 3s 的逐项优化记录 |
| [docs/optimality-audit-20261119.md](docs/optimality-audit-20261119.md) | 性能与稳定性的自审清单 |
| [proto/README.md](proto/README.md) | 用 Python 单独跑通认证协议的步骤，不依赖 GUI |
| [docs/误报申诉材料.md](docs/误报申诉材料.md) | 杀软误报的成因分析与申诉模板 |

其中最值得读的是开发过程文档：它记录了这个项目怎么从「复用现成脚本」走到「自己实现协议层」，以及每一次性能优化的实测数字。

## 参与贡献

欢迎提 Issue 反馈缺陷或补充其他学校的门户差异（不同版本的 Srun / ePortal 字段并不一致）。提交 PR 前请确认：

- `cd src-tauri && cargo test` 全部通过，`cargo clippy -- -D warnings` 无告警
- `node security-check.cjs` 通过（校验凭据不落盘、日志脱敏等回归约束）
- 不要把任何真实学号、密码、抓包凭据、内网 IP 提交进仓库，样本请用 `20250000000` 这类假值

## 许可证

GPL-3.0，见 [LICENSE](LICENSE)。
