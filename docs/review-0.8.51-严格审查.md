# iHBUT-Login 0.8.51 严格代码审查

> 审查对象：`D:\Data\WorkBuddy\Work\校园网\iHBUT-Login\update-site\ihbut-login-0.8.51-x64-setup.msi`
> 实际审查内容：产出该 MSI 的全部源码与构建链（`src-tauri/src/*.rs` ≈ 9.1k 行、`ui/app.js` 1078 行、`tools/build-msi.js`、`update-site/*`），
> 以及对 MSI 本身可验证的元数据。MSI 是二进制产物，无法逐行审查（见「假设与待补上下文」）。
> 行号基线：提交 `da4cb80`（0.8.51）。

## 零、已实测确认的事实

| 检查项 | 结果 | 方法 |
|---|---|---|
| 安装包 SHA256 与清单一致 | ✅ `555fb741…6bfb76` | `sha256sum` vs `version.json` |
| 安装包有 Authenticode 签名 | ❌ 未签名（`NotSigned`） | `Get-AuthenticodeSignature` |
| 更新清单有 Ed25519 签名 | ❌ 部署目录无 `version.json.sig`，构建未注入公钥 | `ls`、`build.rs:2-8`、`README.md:98` |
| 仓库是否曾提交凭据 | ✅ 未提交（`*.cred` / `config.json` 无历史） | `git log --all --` |
| 仓库远端 | 无 remote（纯本地仓库） | `git remote -v` |

---

## 一、问题清单（按严重程度）

| # | 级别 | 位置 | 一句话 |
|---|---|---|---|
| S-1 | **严重** | `lib.rs:1008-1016`、`update_signature.rs:4`、`build.rs:2-8` | 更新链没有信任根：清单与安装包同源，静默安装可被上游篡改 |
| S-2 | **高** | `installer-hooks.nsh:8-26`、`build-msi.js:91-106`、`tauri.conf.json:26-42` | MSI 卸载不清理计划任务 / Run 键 / 凭据，留下指向已删 exe 的自启项 |
| S-3 | **高** | `eportal.rs:973-996`、`eportal.rs:123-128` | 门户全 HTTP，RSA 公钥经同一明文信道下发，同网段可主动替换取明文密码 |
| S-4 | 中 | `eportal.rs:346、1362-1367、1412` | 配置项 `portalPort` 在探针/缓存路径上失效，写死 80 |
| S-5 | 中 | `lib.rs:681-683` vs `715-777` | 节流检查放在探测之前，与注释语义矛盾：已在线用户 4 秒内点「登录」被拒 |
| S-6 | 中 | `lib.rs:878、912` | 持 `login_lock` 期间做阻塞式网络查询，拨开关时界面可卡十几秒，且阻塞登录/注销 |
| S-7 | 中 | `lib.rs:2101-2104`、`app.js:599-610` | 明文密码经 IPC 进 WebView 并落入 DOM input |
| S-8 | 中 | `build-msi.js:113` | 正则 `[\s\S]*?</InstallExecuteSequence>` 会连带删除该序列中其它条目（可能含 `LaunchApplication`） |
| S-9 | 中 | `tauri.conf.json:27-41`、`security-check.cjs:105` | 构建配置仍指向 NSIS，实际分发改 MSI，单一事实源缺失，安全回归脚本失效 |
| S-10 | 中低 | `lib.rs:2291-2304`、`1364-1378`、`logx.rs:297-310` | `CreateMutexW` 后未先 `SetLastError(0)` 就判断 `ERROR_ALREADY_EXISTS`，可能误判「已有进程」 |
| S-11 | 低 | `eportal.rs:679` | `c as u32 as u8` 静默截断非 ASCII 密码 |
| S-12 | 低 | `lib.rs:1712-1721`、`3083-3089` | `--notify-update` 可执行参数里给的任意 exe；`fit_window` 无边界校验 |
| S-13 | 低 | `logx.rs:216-222、284-353` | 裁剪只互斥「裁剪」不互斥「写入」；队列满的同步兜底会打乱行序 |
| S-14 | 低 | `eportal.rs:2041-2088`、`security-check.cjs:22-37` | 测试与开发机环境耦合；前端安全回归靠字符串切片，改名即静默失效 |
| S-15 | 低 | `lib.rs:38-47` vs `app.js:50`、`logx.rs:50` | 注释仍写「最多 5000 行」，实际上限 2000 |

---

## 二、逐条说明

### S-1（严重）更新链没有信任根

**位置**：`src-tauri/src/update_signature.rs:4`（`option_env!`）、`lib.rs:1008-1016`（`if let Some(key)` 才验签）、`src-tauri/build.rs:2-8`（未设环境变量只 `cargo:warning`）。

**现状**：0.8.51 的构建未注入 `IHBUT_UPDATE_PUBLIC_KEY_HEX`，`PUBLIC_KEY == None`，`fetch_manifest` 整段验签被跳过；`version.json` 与 `.sig` 都不存在，MSI 也没有 Authenticode 签名。真正把关的只有 HTTPS + 清单内自带的 SHA256。

**影响**：SHA256 与 URL 在同一份可信度为零的清单里，只能证明「下载到的字节 == 清单说的字节」，不能证明「清单是发布者写的」。任何能控制 `ihbut-update.pages.dev` 项目（Cloudflare 账号/API Token 泄露、共享设备残留会话）或能对 pages.dev 做有效 TLS 中间人的一方，都可以发布一份指向自己 MSI 的 `version.json`，客户端会在用户点一次「立即更新」后以 `/qn` 静默安装——这是完整的远端代码执行链，且因为 `PUBLIC_KEY=None` 时连「缺签即拒绝」都没有。

**复现**：拿一个能写 pages.dev 项目的会话，上传 `{"version":"9.9.9","url":"https://…/evil.msi","sha256":"<evil 的哈希>"}` 与 evil.msi；旧客户端 2.5 秒后弹「发现新版本」，点立即更新即装。

**建议**（按性价比排序）：
1. 生成 Ed25519 发布密钥，构建环境注入公钥，`cargo build` 强制 `assert!` 已存在（把 `build.rs` 的 warning 改成 error，避免再次「忘了配」）；
2. 把 `fetch_manifest` 改成「无公钥 = 拒绝更新」，或单独保留一个显式的 `--allow-unsigned-update` 开发开关；
3. 给 MSI 做 Authenticode（EV 或 OV 均可显著抬高 SmartScreen/杀软门槛，也与「未知发布者」的观感问题一起解决）；
4. 发布流程里 `sign-manifest.cjs` 已实现且自检完备（`sign-manifest.cjs:5-27`），只差密钥与强制开关。

### S-2（高）MSI 卸载残留自启项与凭据

**位置**：`installer-hooks.nsh:8-26`（删计划任务 + `DeleteRegValue HKCU …Run`，仅在 NSIS 卸载钩子里）、`tools/build-msi.js:91-106`（MSI 的清理组件只删旧 NSIS 的卸载注册项与 `uninstall.exe`）。

**影响**：0.8.45 起分发改成 MSI，而「开启过开机自动登录」的用户在卸载后：
- 计划任务 `\iHBUT Login` 仍在（`%SystemRoot%\System32\Tasks\iHBUT Login`），每次登录由任务计划服务拉起一个**已被删除的 exe**，任务历史里留下 0x80070002；
- 若历史上用过 Run 键（旧版回退路径），`HKCU\…\CurrentVersion\Run\iHBUT Login` 也不会被删，行为同上；
- `%LOCALAPPDATA%\iHBUT-Login\.cred`（DPAPI 密文）、`config.json`、`nas-cache.json`、`app.log` 全部保留。DPAPI 限制了可利用性，但「卸载后凭据还在」本身不符合用户预期，且在共享电脑上意味着下一个人装同版本即自动继承学号与密码。

**复现**：设置里打开「开机自动登录」→ 控制面板卸载 → `schtasks /Query /TN "iHBUT Login"` 仍能查到；注销重登可见任务启动失败记录。

**建议**：在 `build-msi.js` 里增加一个卸载期 CustomAction（`REMOVE="ALL"` 时执行），或让客户端提供 `--uninstall-cleanup`（删任务、删 Run 值、可选清凭据），由 MSI 在 `InstallFinalize` 前调用。清理逻辑已有现成实现（`autostart::disable()`），不必重写。

### S-3（高）门户全 HTTP，加密公钥同源下发

**位置**：`eportal.rs:730-739`（`http://{host}:{port}/eportal/InterFace.do`）、`eportal.rs:973-996`（取 `publicKeyModulus` 后加密）、`eportal.rs:123-128`（`needs_encrypt` 缺失按 true）。

**影响**：`needs_encrypt` 的防御只覆盖「字段缺失」这种**意外**降级；面对**主动**中间人无效——攻击者在同一二层网络里篡改 `pageInfo` 响应，返回 `passwordEncrypt=false` 即可拿到明文，或返回自己的 modulus 拿到可解密的密文。明文密码随后很可能被拿去撞其它系统（学号 + 常用密码）。

**复现**：同级网络 ARP 欺骗 + 劫持 172.16.54.18:80，改写 `method=pageInfo` 响应体。

**建议**：协议侧无法根治（门户只有 HTTP），可行的加固是**检测**而非防御：
1. 记录并比对 `publicKeyModulus` 指纹（首次见到时写入 `nas-cache.json` 同类本地文件），发生变化时在界面明确警告而不是静默继续；
2. `passwordEncrypt=false` 时要求用户二次确认（正常校园网从不下发 false，出现即异常）；
3. 文档与界面提示「此密码会以可被同网段截获的方式提交，勿复用重要密码」。

### S-4（中）`portalPort` 在探针/缓存路径上失效

**位置**：`eportal.rs:1412`（`PortalClient::new(portal_host, 80)`）、`eportal.rs:346`（缓存自查同样写死 80）、`eportal.rs:1362-1367`（`portal_tcp_reachable` 固定 80）、`lib.rs:2311-2319`（`local_ip_for` 固定 80 选路）。

**影响**：`AppConfig.portal_port`（`config.rs:21`）只在 `login`/`logout`/`query_status` 构造客户端时生效，探针、缓存判定、TCP 可达性、路由选择全部忽略它。把端口改成 8080 后，探针打 80 拿不到 302 → 落到「阶段 4 自建参数」→ 提交仍走 8080 → 结果为「网络未就绪」或参数错乱，用户看到的现象与配置完全对不上。

**建议**：`probe` / `cached_session` / `portal_tcp_reachable` / `local_ip_for` 统一接收 `port`；或干脆删掉这个配置项（内部参数不对外暴露，见 `config.rs:16` 注释）。

### S-5（中）节流检查位置与注释矛盾

**位置**：`lib.rs:679-683`（探测**之前**就 `throttle_left()` 拦），`lib.rs:168-174`（注释：「已在线、跳过登录」不该占掉窗口），`lib.rs:715-777`（Online 分支）。

**影响**：真实提交后 4 秒内，用户点「登录」想看当前状态，会在 `probe` 之前被拦下并看到「请等 3 秒再试」。注释承诺的「只是确认一下状态不会被拦」并未实现；`throttle_mark()` 在 Online 分支确实不执行（正确），但检查已经先行。

**复现**：在线状态下 4 秒内连点两次「登录」，第二次报节流而非「当前已在线」。

**建议**：把 `throttle_left()` 检查下移到 `ProbeOutcome::Captive` 分支、`client.login()` 之前（即 `throttle_mark()` 同一位置），保持「检查与打点成对」。

### S-6（中）`login_lock` 内做长耗时查询

**位置**：`lib.rs:878`（`set_settings_blocking` 取锁）→ `lib.rs:912`（`query_status(true)`）；`query_status` 在 `wait` 时最多再睡 1.2s + 2s，且每次 `online_info` 自身超时 6s。

**影响**：拨动「开机自动登录」开关会触发一次带复查的门户查询，最坏十几秒；这期间 `login`/`logout` 全部拿不到锁，界面表现为「点了没反应」。同理 `login_blocking` 持锁期间还会做 `probe`（最坏 6.5s + DNS）+ `wifi::ensure_connected`（20s）+ 复核（15s）。

**建议**：`set_settings` 不要在锁内做网络查询；先落配置、释放锁，再单独 `refresh_state` 回填界面（前端已有 `applyStateResponse` 的 revision 机制，能承受晚到的状态）。

### S-7（中）明文密码进 WebView / DOM

**位置**：`lib.rs:2101-2104`（`get_saved_password` 直接返回明文）、`app.js:599-610`（写进 `el.pwd.value`）。

**影响**：DPAPI 的意义是「静态存储加密」，但这一步把明文搬进了进程内的 WebView 与 DOM。当前 CSP（`default-src 'self'`、无 `unsafe-inline`）与本地资源把风险压得较低，可一旦出现任何注入点（新加的 `innerHTML`、被替换的字体 CSS、未来放宽的 CSP、WebView2 漏洞），`invoke("get_saved_password")` 就是一行取密码的接口。这类「为省一次输入而长期暴露密钥」的取舍，代价与收益不成比例。

**建议**：命令改为返回布尔「有已保存密码」；界面显示占位符 + 「使用已保存密码」勾选，登录时前端传空串（后端 `lib.rs:667-674` 已有该回退分支，正好复用）。

### S-8（中）`build-msi.js` 的正则可能越界删除安装序列

**位置**：`tools/build-msi.js:113`：`wxs.replace(/<CustomAction Id='DownloadAndInvokeBootstrapper'[\s\S]*?<\/InstallExecuteSequence>/, '')`。

**影响**：删除范围从该 CustomAction 一直延伸到**第一个** `</InstallExecuteSequence>`，其间所有元素一起消失。Tauri 模板里 `LaunchApplication` 的序列项也在 `<InstallExecuteSequence>` 内；一旦上游调整了 WebView2 段落的位置，`AUTOLAUNCHAPP` 就会连带被删——表现为「更新装完了但程序不自动回来」，而这正是 0.8.47-0.8.50 反复调试的那条链路。

**建议**：只删除该 CustomAction 与对应的 `<Custom Action='…'>` 序列项（按 Id 精确匹配两处），删除后断言 `LaunchApplication` / `AUTOLAUNCHAPP` 仍在生成的 `peruser.wxs` 里（`replaceOnce` 的「必须恰好 1 处」思路可以复用）。另外把对 `main.wxs` 的最小版本/结构校验加一条：找不到预期片段就 fail，而不是靠宽松正则猜。

### S-9（中）构建配置与分发产物不一致

**位置**：`tauri.conf.json:27-41`（`targets: ["nsis"]`、`installMode: currentUser`）、`security-check.cjs:105`（断言 NSIS 的 `installMode`）。

**影响**：`npx tauri build` 默认产出的是 NSIS exe，而线上分发与自更新链走的是 `tools/build-msi.js` 二次加工的 MSI。两套安装器各有自己的钩子：NSIS 有桌面快捷方式与自启清理（`installer-hooks.nsh`），MSI 没有。于是「按默认命令构建 → 上传 → 更新」这条最容易被误走的路，会产出与已验证产物行为不同的包（少桌面快捷方式、少卸载清理），而 `security-check.cjs` 此时仍然全绿——它检查的对象已经不是线上产物。

**建议**：把 MSI 设成唯一 target（`"targets": ["msi"]`），`build-msi.js` 作为唯一发布入口；`security-check.cjs` 改为断言 `build-msi.js` 的关键替换存在（`perMachine→perUser`、`ALLUSERS=2`、`MSIINSTALLPERUSER=1`），而不是继续测已不使用的 NSIS 字段。

### S-10（中低）`ERROR_ALREADY_EXISTS` 判断前未清 `GetLastError`

**位置**：`lib.rs:2291-2304`（`try_auto_slot`）、`lib.rs:1364-1378`（`UpdateDownloadGuard`）、`lib.rs:1644-1655`（`try_notify_slot`）、`logx.rs:297-310`（`TrimGuard`）。

**影响**：四处都是「`CreateMutexW` 后立刻 `GetLastError()`」。该 API 仅在「同名对象已存在」时**写入** 183；新建成功时不会清零。若同一线程此前留下过 183（典型来源：`fs::create_dir_all` 命中已存在目录、`CreateDirectoryW` 返回 `ERROR_ALREADY_EXISTS`），就会把「新建成功」误判成「已存在」——`try_auto_slot` 返回 `None` 时，`--check` 会写「界面正在登录或注销，跳过本次巡查」，`login` 会直接报「自动认证正在进行」；`UpdateDownloadGuard` 会误报「已有更新下载正在进行」。

**复现条件**：同一线程先触发一次 183 类失败，再取互斥量。生产日志显示目前很少命中（说明实践中常有别的调用把 last error 覆盖成别的值），属于「概率性、难查、症状是静默不干活」的一类。

**建议**：`CreateMutexW` 前 `SetLastError(0)`，或用 `winapi` 风格的封装函数统一处理；成本一行。

### S-11（低）非 ASCII 密码被静默截断

**位置**：`eportal.rs:679`：`plain.chars().map(|c| c as u32 as u8)`。

**影响**：中文/全角密码每位只保留低 8 位，发出去的是错密码，服务端回「账号或密码不正确」，用户会以为自己输错。认证页 JS 的行为也不等价（`charCodeAt` 保留 16 位）。

**建议**：密码非 ASCII 时前端直接提示「校园网密码暂不支持非 ASCII 字符」，或按 `charCodeAt & 0xFFFF` 走 UTF-16 打包（需与 Python 参考实现重新对齐）。

### S-12（低）命令行参数驱动的进程启动 / 窗口尺寸

- `lib.rs:1712-1721`：`--notify-update <path>` 只做 `p.exists()` 就 `Command::new(exe)` 启动。同用户可任意执行（本地提权意义不大），但违反「只运行自己」的最小面：把 `exists()` 换成「同目录 + 文件名 + 版本资源校验」即可。
- `lib.rs:3083-3089`：`fit_window(width, height)` 直接 `PhysicalSize::new`，无上限/NaN 校验；`f64::NAN` 会一路传到窗口层。

### S-13（低）日志裁剪的跨进程互斥不完整

**位置**：`logx.rs:289-290`（`TrimGuard` 只互斥裁剪）、`logx.rs:325-353`（就地 `truncate` + 重写）、`logx.rs:216-222`（队列满时调用线程同步写）。

**影响**：GUI / `--auto` / `--check` 三个进程可同时写同一 `app.log`。裁剪方 `truncate(true)` 之后 `write_all`，若另一进程此刻追加，二者可能互相覆盖一段，表现为日志「中间少了几行」或出现半行。另外队列满时的同步兜底绕过了写线程的排序，可能与更早入队的行倒置。仅影响日志完整性，不影响认证结果。

**建议**：裁剪改为「写临时文件 + 原子替换」，避免在活跃文件上就地截断；或把裁剪也放到 `Local\iHBUT-Login-log` 这把全局锁下，写线程与裁剪线程共用。

### S-14（低）测试与安全回归脚本的稳定性

- `eportal.rs:2041-2088`：`local_mac_matches_active_adapter` 断言「本机 MAC 不等于 `b0-25-aa-89-dd-1b`」，`mac_for_local_ip_matches_format` 断言「反查 MAC == getmac 首个 MAC」——都是开发机特有事实，换机器/CI 会红；`raw_get_works` 还依赖外网。
- `wifi.rs:1317-1388`：把测试二进制自己当子进程（`--exact wifi::tests::command_child`），依赖 `cargo test` 的参数形态，改动测试运行方式即失效。
- `security-check.cjs:22-37`：用 `js.indexOf('el.login.onclick =')` 切片后 `vm.runInContext`，任何重命名或换行都会让切片位置错位，脚本可能「静默通过」而不是报错（没有对切片长度/关键内容的断言）。

**建议**：环境相关断言改成 `if let Some(..) { }` 的软校验或 `#[ignore]`；`security-check` 对每个切片加存在性断言（`assert(slice.includes('invoke("login"'))`），保证切片失配立即失败。

### S-15（低）注释与常量漂移

`lib.rs:34-38`、`lib.rs:47-50`（`app.js` 注释）仍写「最多 5000 行」，而 `logx::MAX_LINES`、`app.js:LOG_MAX` 都是 2000（0.8.42 起）。同类问题：`lib.rs:144` 附近注释说「实测连点 5 次会连续被拒」，与 `THROTTLE_WINDOW` 的 4 秒无对应关系，读代码时要重新推断。

---

## 三、性能观察（非缺陷）

1. `build_state`（每 30 秒心跳、每次操作）会：读 `config.json`、`autostart::is_enabled()`（stat 任务文件）、`has_password()`（**每次都做一次 DPAPI 解密**）、读日志尾部 128KB、把最多 500 行日志整体过 IPC。单次都在毫秒级，但 DPAPI 与 500 行 IPC 完全可以缓存/增量（例如 `password_saved` 只在凭据写入时更新）。
2. `probe()` 未认证且 DNS 不可用时，最坏路径是：门户 API 6s + 四路探针 6.5s + DNS 兜底（域名解析本身可卡 11~15s，`ureq` 的 `timeout` 不覆盖 DNS）。这条路径在 `open_portal` / `refresh_state` 里同步执行，用户可见「无响应」。
3. `netsh::run` 对**每次**调用都写一行日志（`netsh.rs:381-385`），开机路径一次巡查可产生十几行；`logx` 已异步化，压力可控，但日志信噪比偏低。

## 四、假设与待补上下文

1. **MSI 内部表结构未验证**：本想用 `WindowsInstaller.Installer` COM 读 `Shortcut` / `Component` / `CustomAction` 表，被本机安全策略拦截。因此「MSI 是否创建桌面快捷方式」「卸载是否清理 Run 键」这两点是从 `build-msi.js` 与 Tauri 模板**推断**的，实测请用 `lessmsi` 或 `msiexec /a` 展开核对。
2. 假设线上 `version.json` 就是仓库里这份（已核对 SHA256 与 URL，未实际请求 pages.dev，故 `pages.dev` 在国内的可达性未验证——`上传说明.txt:30` 自己也写了「大陆不稳定」）。
3. 假设 0.8.51 的发布构建与仓库代码同源（版本号、`Cargo.toml`、`version.json` 一致；二进制未做逆向比对）。
4. 未审查：`ui/app.css`、`ui/fonts/*`（体积与许可）、`legacy/`、`proto/` 的 Python 参考实现、`docs/` 历史文档。
5. 未做动态测试：没有安装该 MSI，也没有对着真实门户跑登录；所有结论来自静态阅读。

## 五、建议的修复顺序

1. **S-1**（信任根）→ 2. **S-2**（卸载残留）→ 3. **S-3**（门户加固，至少检测）→ 4. **S-5 / S-6 / S-7**（都是小改动、直接影响可用性与凭据暴露面）→ 5. **S-8 / S-9**（构建链单一事实源）→ 6. 其余。
