# 收尾与清理计划（0.8.33 → 0.8.34）

> 目标：把 22 个版本的改动入库、把 0.8.34 推上线、清掉观测器；
> 只做"入库 / 修正 / 可观测性 / 发布"，**不改任何会改变启动时序的参数**。

## 0. 前提与约束

- 每项独立可回滚，每批产出可验证物。
- 不引入新依赖；不碰探针、扫描、认证的超时与额度。
- 任何"看起来能更快"的改动，若没有跨样本数据支撑，一律不做。

## 1. 范围

| 类别 | 项 |
|---|---|
| 做 | A 入库 / B 部署 / C 卸观测器 / D SSID 去重 / E 措辞 / F 缓存失配原因 |
| 不做 | G 原生额度（数据否定）/ 常驻守护（单独立项）/ SYSTEM 任务 / 跳过扫描 / 改轮询 / 异步日志 |
| 待评估 | 常驻守护进程（只影响断线重连，不影响开机） |

## 2. 现状事实（决定顺序）

- 最后一次提交是 `ad158bf`（0.8.11）——**0.8.12~0.8.33 共 22 个版本未入库**，25 个文件改动。
- 仓库**无远端**（`git remote` 为空），只有本地 `master`。
- `src-tauri/src/sedHV71Qf`（56KB）是 `wifi.rs` 的 sed 备份残留，无扩展名，cargo 不编译但会进库，**必须删**。
- 线上 `update-site` 停在 0.8.19，目录里保留全部历史安装包（65MB）。
- `update-site/version.json` 的 url 指向 `ihbut-update.pages.dev`，该域名当前可解析（172.66.44.106），但只在已认证网络下才通——所以更新检查失败多半发生在"还没登录"的那一刻，不是域名被封。
- 版本比较是逐段数值比较（`split('.')` → `u32`），0.8.19 → 0.8.34 可正确识别。

## 3. 批次与顺序

| 批 | 内容 | 产出 | 预计 |
|---|---|---|---|
| 一 | A 入库 | 1 个 commit，工作区干净 | 30 min |
| 二 | D/E/F 代码 | 三项改动 + 单测 | 90 min |
| 三 | 打包 0.8.34 + 验收 | 安装包 + 哈希 + 一次真机 | 40 min |
| 四 | B 部署 + C 清理 | version.json 线上生效 + 任务移除 | 30 min |

顺序理由：**先入库**——现在任何一次误操作都会丢 22 个版本；部署放在最后，避免把未验证的改动推给其他机器。

## 4. 逐项

### A. 入库（0.8.12~0.8.33）

动作：
1. 删除 `src-tauri/src/sedHV71Qf`。
2. `.gitignore` 追加 `tools/m1probe/build/`。
3. `git add -A` → `git commit`（单次提交，不用 `--amend`）。

建议 message：

```
release: 0.8.12~0.8.33（启动路径、探针与接入参数缓存）

启动观测：入口/日志/本轮三段计时；巡查准备与探针分段
扫描：原生查询任务复用（迟到结果可复用）、缓存优先、累计等待额度
Wi-Fi：路由宽限 1200→300ms；退避改为边等边探路由
认证：空响应归一、注销失败文案、撤回会把白名单 204 判成在线的第 5 路
新增：接入参数缓存（跳过四路探针），失败自动回退并清除
测试：125 个单测通过；clippy 干净
```

验证：`git status --short` 为空；`git show --stat | tail -3`；确认无 `.exe` / `target/`。
风险：误提交二进制。提交前 `git status --short | grep -iE "\.exe|target/"` 必须为空。
回滚：`git reset --soft HEAD~1`。

### B. 部署 0.8.34

前置：
- 安装包已放入 `update-site/`，命名 `ihbut-login-0.8.34-x64-setup.exe`，与 `version.json` 的 url **完全一致**。
- 目录内**只增不删**：删掉任何一个历史包，对应版本的客户端更新会 404。

动作：
1. 备份：`cp -r update-site update-site.bak-20261120`。
2. 更新 `version.json` 四项：`version` / `url` / `sha256` / `notes`。
3. `wrangler pages deploy update-site --project-name ihbut-update --branch main`
   （令牌从 `%USERPROFILE%\.ihbut-cf-token` 读，不打印到输出）。

验证：
- `curl -s https://ihbut-update.pages.dev/version.json` 返回 0.8.34，sha256 与本地一致；
- `curl -I https://ihbut-update.pages.dev/ihbut-login-0.8.34-x64-setup.exe` 返回 200，长度匹配。

风险：部署是覆盖式的；version.json 指错文件会让所有客户端更新失败（已装版本不受影响）。
回滚：`wrangler pages deploy update-site.bak-20261120 --project-name ihbut-update --branch main`。

### C. 卸载观测器

动作：
1. `Unregister-ScheduledTask -TaskName m1probe -Confirm:$false`。
2. 把 `m1probe.exe` 与最近两份 `m1-probe-*.csv` 移到 `tools/m1probe/removed/`，其余 CSV 删除。

验证：`Get-ScheduledTask -TaskName m1probe` 报不存在；下次开机不再新增 CSV。
风险：无（观测器不参与登录）。
注意：先留一份基线 CSV，作为优化前后唯一的独立对照证据。

### D. 扫描结果按 SSID 去重

文件：`src/wifi/native.rs`（列表汇总处）、`src/wifi.rs`（`ScanRound::describe` 之前）。
改动：新增 `fn dedup_ssid(list: &mut Vec<String>)`——保序、忽略大小写、保留首次出现；原生与 netsh 两条产出路径各调用一次。

验证：
- 单测：`["iHBUT","iHBUT","X"]` → `["iHBUT","X"]`；大小写混合；空列表。
- 真机：日志出现 `3 个网络（iHBUT、…）`，不再出现 `5 个网络（iHBUT、…、iHBUT）`。

风险：`list.len()` 变小，日志数字变化；匹配只做 contains，行为不变。
回滚：删函数与两处调用。

### E. 措辞修正

文件：`src/eportal.rs:1174`、测试 `:1769`。
改动：`"{} 未启动"` → `"{} 未返回（已提前结束）"`。
理由：那一路已经提交、只是没等到结果，写"未启动"会误导排查（已被它误导一次）。
验证：`cargo test`；真机探针日志一行。回滚：字符串还原。

### F. 缓存失配原因

文件：`src/eportal.rs::cached_session`、`src/lib.rs`（调用处）。
改动：`Option<CachedProbe>` → `Result<CachedProbe, CacheMiss>`，`CacheMiss::{NoIp, PortalUnreachable}`；
仅在**本地有缓存文件**时记一行 `SESSION 缓存暂不可用（原因）`，无缓存时不刷日志。
验证：断网跑一次 → 看到"门户不可达"；正常跑 → 看到"使用缓存接入参数"。
风险：签名改动，1 处调用 + 1 个测试。回滚：恢复 Option。

## 5. 不做清单（含一处数据纠正）

| 项 | 结论 | 依据 |
|---|---|---|
| `NATIVE_WAIT_TOTAL` 2500→3500 | **不改** | 全量日志里"原生等待额度用完"出现 **0 次**，已用最大值 2259ms。上一轮说"9 次打满"是把日志固定文案"额度 2500ms"误当成已用值，特此纠正——2500ms 从未成为约束。 |
| 常驻守护进程 | 单独立项 | 只把断线重连从 ~3s 降到 ~1s，对开机 M1u 无影响；需单实例/事件订阅/更新重启，1~2 人日 + 一周观察 |
| SYSTEM 开机任务 | 不做 | M1u 可到 ~0，但凭据跨会话可解 |
| 跳过扫描 | 不做 | 实测关联 0.72→2.58s |
| 改 500ms 验证轮询 | 不做 | 服务端固定 ~540ms 才 ready |
| 异步日志 | 不做 | 入口→日志 0.00s，已被数据否定 |

## 6. 交付物

- 2 个 commit（0.8.12~0.8.33、0.8.34）
- `iHBUT Login_0.8.34_x64-setup.exe` + SHA-256
- 线上 `version.json` = 0.8.34
- `m1probe` 已移除，保留 2 份基线 CSV
- 本文档 + 工作日志各一条记录

## 7. 风险登记

| 风险 | 触发条件 | 处置 |
|---|---|---|
| 部署覆盖丢历史包 | 部署前删了目录内旧 exe | 只增不删；部署前整目录备份 |
| version.json 指向不存在的文件 | 文件名与 url 不一致 | 部署后 `curl -I` 验证 200 + 长度 |
| 提交混入二进制 | 新安装包未忽略 | 提交前 grep 检查 |
| 去重影响匹配 | 同 SSID 不同加密方式 | 只影响展示与"是否在列表"判断，连接仍按 SSID |
