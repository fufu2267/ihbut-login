# 修改计划：0.8.33 → 0.8.34（2026-11-22）

> 本计划取代 `cleanup-plan-20261120.md`。差别有两处：**新增 G1/G2**（来自 11-21 00:00 的真实事故），
> **撤销 G3**（论证后确认它没有价值）。其余项目与顺序沿用，并补上本次实测到的行号。

---

## 0. 一页结论

| # | 项 | 类型 | 是否改时序 | 预期收益 | 风险 |
|---|---|---|---|---|---|
| G1 | 复核轮询区分「连不上」与「响应异常」 | 代码 | **是**（唯一一项） | 事故场景 −4.5s | 最坏 +1.3s，有硬上限 |
| G2 | 只在参数被服务端拒绝时才清缓存 | 代码 | 否 | 下次开机 −0.4~1.1s | 极低 |
| F | 缓存失配写清原因 | 日志 | 否 | 可诊断性 | 无 |
| E | `未启动` → `未返回（已提前结束）` | 日志 | 否 | 不再误导排查 | 无 |
| H | 去掉 `复核未通过：复核未通过：` 重复前缀 | 日志 | 否 | 可读性 | 无 |
| D | 扫描结果按 SSID 去重 | 显示 | 否 | 日志不再出现重复网络 | 无 |
| A | 22 个版本入库 | 仓库 | 否 | 不再有丢失风险 | 误提交二进制 |
| B | 打包 0.8.34 | 产物 | 否 | — | 版本号三处不同步 |
| C | 部署到 update-site | 线上 | 否 | 用户能更新 | 覆盖式部署 |
| I | 卸掉 m1probe | 环境 | 否 | 不再产生 CSV | 无 |

**只有 G1 会改变启动时序，其余全部是"日志/显示/仓库/分发"。**
所以本批的验证重点只有一条：G1 不能把任何原本成功的情况变慢。

预计工作量：代码 1.5 小时（含单测）、打包 15 分、两次冷启动验证 20 分、部署与收尾 30 分。

---

## 1. 现状核对（2026-11-22 18:10 实测）

| 项 | 实测值 |
|---|---|
| 版本 | `src-tauri/Cargo.toml` = 0.8.33；`Cargo.lock:1706` = 0.8.33（已同步） |
| 仓库 | 最后提交 `ad158bf`（0.8.11）；**0.8.12~0.8.33 共 22 个版本未入库**；25 个已跟踪文件被改 + 9 个未跟踪 |
| 远端 | 无（`git remote` 为空） |
| 线上 | `update-site/version.json` = **0.8.19**，url 指向 `ihbut-update.pages.dev` |
| 更新源目录 | 65MB，33 个历史 exe，**只增不删** |
| 残留文件 | `src-tauri/src/sedHV71Qf`，56,670 字节，是 `wifi.rs` 的 sed 备份，无扩展名 |
| 单测 | 131 个 `#[test]` |
| 观测器 | 计划任务 `m1probe`，State = **Ready**（还在跑） |
| 安装包 | 根目录 `iHBUT Login_0.8.33_x64-setup.exe`；update-site 内是 `ihbut-login-0.8.33-x64-setup.exe`（**两种命名，部署时要改名**） |

未跟踪文件清单（逐个决定去留）：

```
docs/cleanup-plan-20261120.md      入库
docs/optimality-audit-20261119.md  入库
docs/误报申诉材料.md                入库
docs/plan-0.8.34-20261122.md       入库（本文）
security-check.cjs                 入库（已看过：只读 ui/ 与 tauri.conf，无本机路径、无令牌）
src-tauri/src/sedHV71Qf            **删除**
src-tauri/src/update_signature.rs  入库
src-tauri/src/wifi/                入库
tools/                             入库（但 build/ 与 target/ 必须忽略）
ui/app.css, ui/app.js              入库
update-site/sign-manifest.cjs      入库
```

---

## 2. 证据：为什么是这几项

### 2.1 事故复盘：2026-11-21 00:00:36 → 00:00:50

| 时刻 | 日志 | 含义 |
|---|---|---|
| 00:00:43.292 | `=== 第 1 轮 ===` | 提交前 |
| 00:00:43.491 | `pageInfo` 1858B，RSA 就绪 | 参数可用 |
| 00:00:43.788 | `响应 result=success` | **服务端已受理** |
| 00:00:43.834 | 复核第 1 次（立即，不等待） | |
| 00:00:44.905 | `连续 3 次请求失败，停止复核` | **1.07 秒就判死**，3 次全是"空响应" |
| 00:00:44.934 | `已清除接入参数缓存` | 参数本来是好的，被错杀 |
| 00:00:46.945 | 2 秒后重新探针，门户仍回 130 字节异常体 | 说明门户确实处于过渡态 |
| 00:00:50.062 | 探针经 `generate_204` 判在线，收工 | |
| 00:00:50.063 | `本轮认证及其他处理 8.48s` / `开机 → 结果 39.08s` | 比同类样本多 5s |

**损失核算**：`44.905 → 50.062 = 5.16s`，其中 2s 是固定睡眠、3.1s 是重新探针等待两路 3 秒超时。
如果复核不被空响应打断，按服务端 540ms~2s 就绪的常规表现，应在 45.5 左右成功 —— **净省约 4.5 秒**，
而且不会丢掉缓存（丢掉缓存会让"下一次开机"重新付 0.4~1.1s 探针钱）。

三个错误判断串成了一条链，缺一不可：

1. `wait_until_online` 把所有 `Err` 一视同仁 → 空响应被当成"链路断了"；
2. 复核判死后 `forget_session()` 无条件执行 → 好参数被删；
3. 删除后固定 `sleep(2s)` → 无论如何先交 2 秒。

G1 修第 1 条，G2 修第 2 条。第 3 条**不动**：这 2 秒只在真的失败时才走，
而真失败时让服务端缓一下是对的（改成立刻重试会把一次失败变成两次失败）。

### 2.2 为什么不再动别的参数

`docs/optimality-audit-20261119.md` 已用数据否定：`NATIVE_WAIT_TOTAL`（从未打满，最大 2259ms）、
跳过扫描（关联 0.72→2.58s）、500ms 轮询（服务端固定 ~540ms 才 ready）、异步日志（入口→日志 0.00s）、
第 5 路 204 探针（本校白名单会把未认证也回 204）。本计划**一条都不碰**。

---

## 3. 逐项改动

### G1（P1）复核轮询区分错误类型

**文件**：`src-tauri/src/eportal.rs:1036`（`errors` 声明）、`:1072-1080`（`Err` 分支）

**现状**

```rust
let mut errors = 0u32;
...
Err(e) => {
    errors += 1;
    last.message = Some(e.to_string());
    if errors >= 3 { crate::trace!("VERIFY", "连续 {} 次请求失败，停止复核", errors); break; }
}
```

`online_info` 的两类失败语义完全不同：

| 变体 | 来源 | 含义 | 该怎么办 |
|---|---|---|---|
| `Unreachable` | TCP 连不上 / 超时 | 链路真的断了 | 3 次即停（保留原逻辑） |
| `BadResponse` | 空响应、非 JSON、解析失败 | 门户正在切换状态 | **继续等**，但不能无限等 |

**改法**

```rust
let mut errors = 0u32;   // 连不上：致命，3 次即停
let mut bad = 0u32;      // 响应异常：门户过渡态，给 6 次机会
...
Err(e) => {
    let unreachable = matches!(e, EportalError::Unreachable(_));
    last.message = Some(e.to_string());
    if unreachable {
        errors += 1;
        if errors >= 3 {
            crate::trace!("VERIFY", "连续 {} 次连不上门户，停止复核", errors);
            break;
        }
    } else {
        // login 已受理后门户会短暂返回空体/非 JSON（2026-11-21 00:00 实测 3 次），
        // 旧逻辑把它当致命错误，1.07 秒判死，白丢 5.16 秒。
        bad += 1;
        if bad >= 6 {
            crate::trace!("VERIFY", "连续 {} 次响应异常，停止复核", bad);
            break;
        }
    }
}
```

同时在函数末尾补一行收尾日志（不改返回值）：

```rust
crate::trace!("VERIFY", "复核结束：尝试 {} 次 / 连不上 {} 次 / 响应异常 {} 次", attempts, errors, bad);
```

**阈值依据**：6 × 500ms = 3s，是服务端常规就绪时间（540ms）的 5.5 倍，仍远小于 15s 总预算。
最坏情况比现在慢 `3s − 1.07s ≈ 1.9s`，但只在"门户连续 6 次都返回乱码"这种本来就会失败的情况下发生。

**验证**

- 单测 1：抽出纯函数 `fn verify_error_is_fatal(e: &EportalError) -> bool`，断言 `Unreachable → true`、`BadResponse → false`、`Rejected → false`。
- 单测 2：本地假门户，前 3 次回空体、第 4 次回 success → `wait_until_online(.., 5, Duration::ZERO)` 返回 `Ok`（interval 传 0，测试不等待）。
- 单测 3：假门户一直回空体 → 第 6 次后返回 `Err`，且日志含 `响应异常 6 次`。
- 真机：连续两次冷启动，日志不得出现 `连续 3 次请求失败`；正常路径 `VERIFY` 段不得比 0.8.33 慢 0.5s 以上。

**风险**：把"真断网"误判成"过渡态"时，会多等最多 3s 才失败。已由 `Unreachable` 单独计数兜住。

**回滚**：恢复 `errors += 1` 单计数，删 `bad`。

---

### G2（P1）只在参数被拒绝时清缓存

**文件**：`src-tauri/src/lib.rs:2499`（循环前）、`:2514`（缓存命中赋值）、`:2703`（`client.login` 调用）、`:2748-2751`（清缓存）

**现状**

```rust
if round == 1 {
    eportal::forget_session();       // 无条件
    logx::write("PROBE", "等待 2 秒后重新探测，尝试刷新接入参数");
    std::thread::sleep(Duration::from_secs(2));
```

两个问题：

1. 用的是**探针**取来的参数（本次没用缓存），也会把磁盘上那份好缓存删掉；
2. 即便 `login` 已经 `success`（参数显然是对的），复核失败也会删。

**改法**

```rust
let mut used_cache = false;         // 本轮 session 是否来自缓存
let mut submit_accepted = false;    // login 是否被服务端受理

// 缓存命中分支
Some(eportal::CachedProbe::Session(s)) => { used_cache = true; break s; }

// login 成功分支（第一行）
Ok(report) => { submit_accepted = true; ... }

// 第 1 轮失败后
if round == 1 {
    if used_cache && !submit_accepted {
        // 参数在"提交阶段"就失败：pageInfo 拿不到公钥 / login 被拒 → 大概率换了 AP/AC
        eportal::forget_session();
    } else if used_cache {
        logx::write("SESSION", "缓存参数已被服务端受理，保留缓存（复核失败与参数无关）");
    }
    ...
    // 探针取到新参数时，必须把 used_cache 归零
    ProbeOutcome::Captive(loc) => { ...; session = s; used_cache = false; }
```

**验证**

- 单测不易覆盖（跨 `run_auto`），改为**真机验证**：手工把 `%LOCALAPPDATA%\iHBUT-Login\nas-cache.json` 改坏一个字段
  （如 `nasip` 改成 `10.0.0.1`）→ 跑一次 → 日志出现 `已清除接入参数缓存`；再正常跑一次 → 日志出现 `保留缓存`。
- 断网状态下不得出现 `保留缓存`。

**风险**：参数在复核阶段才失效（缓存"看起来对但实际不行"）时会多试一轮。已有第 2 轮探针兜底，最坏 2s。

**回滚**：恢复无条件 `forget_session()`。

---

### F（P2）缓存失配写清原因

**文件**：`src-tauri/src/eportal.rs:332`（`cached_session` 签名）、`:333-336`（两个 `return None`）、`src-tauri/src/lib.rs:2501`（`match`）

**改法**

```rust
pub enum CacheMiss { NoIp, PortalUnreachable }

pub fn cached_session(cache: &NasCache, portal_host: &str) -> Result<CachedProbe, CacheMiss> {
    let ip = local_ip_for(portal_host).ok_or(CacheMiss::NoIp)?;
    if !portal_tcp_reachable(portal_host) {
        return Err(CacheMiss::PortalUnreachable);
    }
    ...
}
```

调用侧：

```rust
Err(miss) => {
    logx::write("SESSION", &format!("缓存暂不可用（{}），本轮走探针", match miss {
        eportal::CacheMiss::NoIp => "本机还没有地址",
        eportal::CacheMiss::PortalUnreachable => "门户不可达",
    }));
}
```

注意：只在**有缓存文件**时才会走到这里（`cached` 为 `Some`），所以不会给无缓存的机器刷日志。
但开机第一轮通常是 `NoIp` 且每轮都试一次 —— 加一个 `cell` 记录"同原因只写一次"，
否则 12 轮重试会写 12 行。**这一条是必须的**，不做就等于把日志变成噪声。

**验证**：断网跑一次 → 出现一次"门户不可达"；正常冷启动 → 出现一次"本机还没有地址"，
且后续轮次不再重复；`cargo test` 里 `nas_cache_*` 两个用例仍通过。

**风险**：签名改动，2 个调用点 + 1 个测试。**回滚**：恢复 `Option`。

---

### E（P2）措辞修正

**文件**：`src-tauri/src/eportal.rs:1174`，测试 `:1769`

```rust
_ => format!("{} 未启动", self.host),        →   _ => format!("{} 未返回（已提前结束）", self.host),
```

理由：那一路**已经提交、只是没等到结果**（探针提前返回时线程仍在跑）。写"未启动"会让人误以为是线程没起来 ——
排查时已被它误导过一次。测试同字符串一起改。

**验证**：`cargo test`；真机探针日志一行。**回滚**：字符串还原。

---

### H（P2）重复前缀

**文件**：`src-tauri/src/lib.rs:2734`、`:2849`

现状：`复核未通过：复核未通过：响应异常：…`（`e` 自身已带前缀）。

```rust
Err(e) => logx::error("VERIFY", &format!("复核未通过：{}", e)),
   →   Err(e) => logx::error("VERIFY", &e.to_string()),
```

两处都改。**回滚**：还原 format。

---

### D（P3）扫描结果按 SSID 去重

**文件**：`src-tauri/src/wifi.rs`

现状日志：`3 个网络（iHBUT、DIRECT-HZBREEZEmsVG、iHBUT）` —— 同一个 AP 被列出两次（同名多个 BSSID 合并后未去重）。

落点只有一个：`scan_round()`（`wifi.rs:398`）里有**两处**构造 `ScanRound` 的 `list` 字段 ——
原生分支 `:424` 的 `nets.into_iter().map(|n| n.ssid).collect()`，`netsh` 分支 `:441`。
两处都过一遍去重即可，不必改 `native.rs` / `netsh.rs` 的解析函数（它们各自有单测，动了要一起改）。

**改法**

```rust
/// 保序去重，忽略大小写，保留首次出现的写法。
fn dedup_ssid(list: Vec<String>) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    list.into_iter()
        .filter(|s| seen.insert(s.to_ascii_lowercase()))
        .collect()
}
```

调用：`list: Some(dedup_ssid(nets.into_iter().map(|n| n.ssid).collect()))`，netsh 分支同样包一层。

**验证**：单测 `["iHBUT","iHBUT","X"] → ["iHBUT","X"]`、大小写混合、空列表；
真机日志出现 `2 个网络（iHBUT、DIRECT-…）`。

**风险**：`list.len()` 变小，仅影响日志数字；匹配是 `contains`，行为不变。
**回滚**：删函数与两处调用。

---

## 4. 收尾四件事

### A. 入库（0.8.12~0.8.33）

顺序：

1. `rm src-tauri/src/sedHV71Qf`（56KB 备份残留）。
2. `.gitignore` 追加 `tools/m1probe/build/`（现有只有 `/tools/m1probe/target/`）。
3. `security-check.cjs` 已确认无本机路径/令牌，直接入库（它是 CSP 与密码回填的回归检查，值得留）。
4. `git add -A` → 提交前必查：
   ```bash
   git status --short | grep -iE "\.exe|\.msi|target/|node_modules"   # 必须为空
   git diff --cached --stat | tail -3                                  # 确认规模合理
   ```
5. 单次提交，不用 `--amend`：

```
release: 0.8.12~0.8.33（启动路径、探针与接入参数缓存）

启动：入口/日志/本轮三段计时；巡查准备与探针分段
扫描：原生查询任务复用（迟到结果可复用）、缓存优先、累计等待额度
Wi-Fi：路由宽限 1200→300ms；退避改为边等边探路
认证：空响应归一、注销失败文案、撤回会把白名单 204 判成在线的第 5 路
新增：接入参数缓存（跳过四路探针），失败自动回退并清除
测试：131 个单测通过
```

**验证**：`git status --short` 为空。
**回滚**：`git reset --soft HEAD~1`。

> 无远端。要不要建远端（私有仓库）本次不做决定，但**强烈建议**在部署前把仓库推到 U 盘或第二块盘 ——
> 22 个版本只有一个本地副本，是当前最大的单点风险。

### B. 打包 0.8.34

版本号只有两处（本项目没有 `package.json`，`tauri.conf.json` 也不带 version）：

1. `src-tauri/Cargo.toml` → `version = "0.8.34"`
2. `src-tauri/Cargo.lock:1706` → `version = "0.8.34"`（**必须手改**，否则 `tauri build` 会报"拒绝访问"）

命令：

```bash
node "$LOCALAPPDATA/npm-cache/_npx/14de0bbb272af118/node_modules/@tauri-apps/cli/tauri.js" build
```

产物：`src-tauri/target/release/bundle/nsis/iHBUT Login_0.8.34_x64-setup.exe`
拷到仓库根目录，并复制一份到 `update-site/` 但**改名为** `ihbut-login-0.8.34-x64-setup.exe`
（与 `version.json` 的 url 字段必须逐字一致）。

**验证**：安装包大小 ≈ 3.67MB；`certutil -hashfile "<path>" SHA256` 记下值；
装一次并在"关于"里确认 0.8.34。

### C. 部署

前置：目录内历史 exe **只增不删**（删任何一个，对应版本的客户端更新会 404）。

1. 备份：`cp -r update-site update-site.bak-20261122`
2. 改 `update-site/version.json` 四项：`version` / `url` / `sha256` / `notes`
   （notes 用换行分隔的短句，写清"复核判定修正"与"缓存保留条件"，不要写实现细节）
3. 部署（令牌从文件读，不打印）：
   ```bash
   cd "<repo>" && \
   CLOUDFLARE_API_TOKEN="$(cat "$USERPROFILE/.ihbut-cf-token")" \
   CLOUDFLARE_ACCOUNT_ID="<your-account-id>" \
   node "npx wrangler" \
     pages deploy update-site --project-name ihbut-update --branch main
   ```
4. 验证：
   ```bash
   curl -s https://ihbut-update.pages.dev/version.json           # 应为 0.8.34，sha256 与本地一致
   curl -I https://ihbut-update.pages.dev/ihbut-login-0.8.34-x64-setup.exe   # 200 + 长度匹配
   ```

**风险**：覆盖式部署；`version.json` 指错文件会让所有客户端更新失败（已装版本不受影响）。
**回滚**：`wrangler pages deploy update-site.bak-20261122 --project-name ihbut-update --branch main`。

> 待确认（不阻塞本次）：`*.pages.dev` 在部分地区不可达。部署后在**校外网络**（手机热点）
> 访问一次 version.json；若不通，把 update-site 绑到已托管在 Cloudflare 的
> `example.com` 子域，并把 `version.json` 的 url 一起改掉 —— 否则部署了也没人能更新。

### I. 卸掉观测器（**最后做，先取 2 份 0.8.34 的基线**）

```powershell
Unregister-ScheduledTask -TaskName m1probe -Confirm:$false
```

把 `m1probe.exe` 与最近 2 份 `m1-probe-*.csv` 移到 `tools/m1probe/removed/`，其余 CSV 删除。
保留的 2 份是"优化前后唯一的独立对照证据"。

**验证**：`Get-ScheduledTask -TaskName m1probe` 报不存在；下次开机不再新增 CSV。

---

## 5. 执行顺序

| 步 | 内容 | 产出 | 预计 |
|---|---|---|---|
| 1 | A 入库 + 删 `sedHV71Qf` | 1 个 commit，工作区干净 | 20 min |
| 2 | G1 + G2 代码与单测 | 编译通过，134 测试 | 60 min |
| 3 | F + E + H + D | 同上 | 30 min |
| 4 | 打包 0.8.34 | exe + SHA-256 | 15 min |
| 5 | 真机验证：两次冷启动 | 两份 `0.8.34` 日志 + CSV | 20 min |
| 6 | C 部署 | 线上 version.json = 0.8.34 | 15 min |
| 7 | I 卸观测器 + 第二条 commit | 仓库干净，任务消失 | 10 min |

顺序理由：
- **先入库**：现在任何一次误操作都会丢 22 个版本。
- **代码在打包前全部做完**：只打一次包，避免 0.8.34 出现多个不同内容的安装包。
- **真机验证在部署前**：G1 是唯一改时序的项，没验证不上线。
- **卸观测器在验证后**：它要在第 5 步提供独立对照。

---

## 6. 验收口径

| 项 | 通过标准 |
|---|---|
| 单测 | 134 个全过（131 + 3 个新增）；`cargo clippy` 无新告警 |
| G1 正常路径 | 两次冷启动，`VERIFY` 段 ≤ 2.5s；无 `连续 3 次请求失败` |
| G1 异常路径 | 出现空响应时，日志是 `响应异常 N 次` 而非 `连不上`；不再 1 秒判死 |
| G2 | 正常开机不再出现 `已清除接入参数缓存`；坏参数时仍会清 |
| 整体 | M1u（桌面就绪→能上网）≤ 7s；本轮 ≤ 7s（0.8.33 六样本区间 5.67~6.94） |
| 部署 | `version.json` = 0.8.34，sha256 一致，exe `curl -I` 200 |
| 仓库 | `git status --short` 为空，`git log` 可见两个新 commit |

回归红线（出现任一条即回滚 G1/G2）：
- 冷启动 M1u 超过 9.5s（0.8.33 的六样本最差值）；
- 正常路径出现 `复核未通过`；
- 出现"当前已在线"但实际打不开网页（假在线）。

---

## 7. 不做清单（含一条撤销）

| 项 | 结论 | 依据 |
|---|---|---|
| **G3 探到 Online 时回写缓存** | **撤销** | 论证后不成立：走到这个分支时磁盘上**已经有**缓存（`cached` 为 `Some` 才可能进入）；而在离线探针判在线时拿不到 `queryString`（门户只回 userId/ip），**没有东西可写**。原计划这条是空操作。 |
| 复核失败后的 2s 睡眠 | 不做 | 只在真失败时走；立刻重试会把一次失败变成两次 |
| 探针 114/1.1.1.1 超时 3s→1.2s | 暂不做 | 能把最坏 3.1s 压到 1.3s，但会动探针语义（慢但有效的 204 会被漏判成 Unknown）。要做得先攒"两路超时时长分布"的样本，本轮样本不足 |
| 常驻守护进程 | 单独立项 | 只把断线重连从 ~3s 降到 ~1s，对开机无影响；1~2 人日 + 一周观察 |
| SYSTEM 开机任务 | 不做 | M1u 可到 ~0，但凭据跨会话可解 |
| 跳过扫描 | 不做 | 实测关联 0.72→2.58s |
| 500ms 复核轮询改快 | 不做 | 服务端固定 ~540ms 才 ready |
| `NATIVE_WAIT_TOTAL` 2500→3500 | 不做 | 全量日志"额度用完"出现 0 次，最大已用 2259ms |
| 异步日志 | 不做 | 入口→日志 0.00s，已被数据否定 |
| 代码签名 / 报毒申诉 / 更新源换域名 | 另立 | 与启动性能无关；申诉材料已在 `docs/误报申诉材料.md` |

---

## 8. 风险登记

| 风险 | 触发条件 | 处置 |
|---|---|---|
| G1 让真断网多等 3s | 门户连不上但返回空体而非连接失败 | `Unreachable` 与 `BadResponse` 分开计数；真机断网演练一次 |
| 提交混入二进制 | 新安装包在仓库根目录且未被忽略 | 提交前 `grep -iE "\.exe|target/"` 必须为空 |
| 部署覆盖丢历史包 | 部署前删了目录内旧 exe | 只增不删；整目录备份 |
| `version.json` 指向不存在的文件 | exe 没改名（`iHBUT Login_0.8.34` vs `ihbut-login-0.8.34`） | 部署后 `curl -I` 验证 200 + 长度 |
| 版本号漏改 Cargo.lock | 只改了 Cargo.toml | 打包前 `grep -A1 'name = "ihbut-login"' src-tauri/Cargo.lock` |
| 22 个版本只有一份本地副本 | 磁盘故障 / 误删 | 部署前先做 A 步，并把仓库复制到第二块盘 |
| pages.dev 在校外不可达 | 部署后没人能更新 | 部署后用手机热点验证；不通则换 `kdns.fr` 子域 |

---

## 9. 交付物

- 2 个 commit（`0.8.12~0.8.33`、`0.8.34`）
- `iHBUT Login_0.8.34_x64-setup.exe` + SHA-256
- 两份 0.8.34 冷启动日志（`%LOCALAPPDATA%\iHBUT-Login\app.log` 片段）
- 线上 `version.json` = 0.8.34
- `m1probe` 任务已移除，保留 2 份基线 CSV
- 本文档 + 工作日志各一条记录
