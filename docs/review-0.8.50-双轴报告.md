# 0.8.50 双轴代码审查报告（Standards × Spec）

> 审查对象：`iHBUT-Login` 0.8.50，基线提交 `a4cac36`
> 行号均以该提交为准；`bc97236` 修复后 watchdog 段下移约 6 行
> 审查方式：两路子代理独立出报，未合并排序；左轴看「代码规范与可维护性」，右轴看「是否按规格实现」
> 本文档由审查输出整理而成；除「已人工复核」一节外，条目均为子代理判定，未逐条二次验证

## 一、总览

| 轴 | 条目数 | 最高级别 | 轴内最严重的一条 |
|---|---:|---|---|
| Standards（规范轴） | 7 | 硬伤 ×1，其余 judgement call | 更新退出路径绕开 `exit_flush`，既违反「所有退出点统一走这里」，也让更新路径不再裁剪日志 |
| Spec（规格轴） | 5 | 实现有误 ×2，超出范围 ×2，缺失 ×1 | 同一处的 300ms 硬退出会丢失末行日志、跳过退出前裁剪 |

两轴在 `lib.rs` 的 watchdog 同一行上**各自独立命中**，说明这不是风格分歧，而是同一个实现缺陷在两个评价体系里都成立。

## 二、并排对照（按位置）

| 位置 | Standards 轴 | Spec 轴 | 当前处置 |
|---|---|---|---|
| `src-tauri/src/lib.rs:1454-1457` | **硬伤**：watchdog 直接 `std::process::exit(0)`，绕过 `exit_flush`（flush + trim），违反函数文档「所有退出点统一走这里」，更新路径不再裁剪到 2000 行 | **实现有误**：300ms 硬退绕过 flush，末行日志与退出前裁剪可能丢失，违背「先写完日志再裁剪」「退出前裁剪」 | **本次已修**：把 flush + trim 前移到 `launch_installer` 之前，watchdog 保持硬退出 |
| `ui/app.js:177` | — | **实现有误**：DONE 白名单只留「登录成功/已在线/结果/本轮总耗时」，`lib.rs:2627、2732` 的「自动登录终止（配置缺失）」「（无认证页参数）」被简洁视图隐藏 | **已修**：白名单加入「自动登录终止」 |
| `ui/app.js:54-57、667` | — | **超出范围**：用 `localStorage` 记住上次视图，切到「丰富」后下次启动默认不再是简洁 | 待确认（产品取舍） |
| `src-tauri/src/lib.rs:1323-1331` | — | **超出范围**：msiexec 额外加 `/l*v` 并落 `.install.log`，规格未要求且不清理 | 保留：GUI 启动时会清理 update 目录中超过 24 小时的文件，已覆盖 `.install.log` |
| `ui/app.js:674-675` | — | **缺失**：「复制」直接输出未脱敏全文并明示含调试信息 | 待办（脱敏开关） |
| 全 diff | judgement call：安装退出、日志入队、前端筛选/文案改动均无新增单测 | — | 部分（141 项回归通过，无针对性测试） |
| `ui/app.js:141-146、158-186、254-283` | judgement call：阶段规则散在配色表、筛选表、文案 if 链三处，新增阶段要同步改三处（Shotgun Surgery） | — | 待重构 |
| `ui/app.js:198-210、236-240` | judgement call：「无时间戳即续行」判定写了两份（LINE_RE 匹配 / `m` 为空） | — | 待重构 |
| `ui/app.js:153、168、177` | judgement call：错误关键词在 `LOG_ERROR_RE` 与 PROBE/WIFI 规则里重复维护 | — | 待重构 |
| `ui/app.js:49-56、665-666` | judgement call：`logMode` 用裸字符串 `simple`/`rich`，读回只认 `=== "rich"`（Primitive Obsession） | — | 待重构 |
| `ui/index.html:125`、`ui/app.js:301-309` | judgement call：按钮文案与 title 各写一份，启动后靠 `syncLogMode` 覆盖保持一致 | — | 待重构 |

## 三、Standards 轴（7 条）

1. **[硬伤]** `src-tauri/src/lib.rs:1454-1456` — watchdog 直接 `std::process::exit(0)`，绕过 `exit_flush`（flush + `trim_to_limit`），既违反该函数文档注释「所有退出点统一走这里」，也使更新路径不再裁剪到 2000 行；最后一行「退出主程序」很可能丢在异步队列里。
   *依据：`lib.rs:3083-3097` 注释、docs 第 3 节 (b) 日志有界。*
2. **[judgement call]** 全 diff — 安装退出路径改写、`logx.rs` 入队逻辑改写、`app.js` 新增约 120 行筛选与文案替换，均无对应单元测试。
   *依据：README `cargo test` 测试惯例。*
3. **[judgement call]** `ui/app.js:141-146、158-186、254-283` — 阶段标签对应的处理规则散在三处（配色 `STAGE`、筛选表 `LOG_TAG_POLICY`、文案正则 `if` 链），新增一个阶段要同步改三处 → Shotgun Surgery / Divergent Change。
4. **[judgement call]** `ui/app.js:198-210` 与 `236-240` — 「无时间戳即上一行续行」的判定写了两份，一份用 `LINE_RE` 匹配，一份用 `m` 为空判断 → Duplicated Code。
5. **[judgement call]** `ui/app.js:153` 与 `168、177` — 失败/不可达/超时/异常等错误关键词在 `LOG_ERROR_RE` 与 PROBE、WIFI 规则里重复维护 → Duplicated Code。
6. **[judgement call]** `ui/app.js:49-56、665-666` — `logMode` 用裸字符串 `simple`/`rich` 表示，读回只认 `=== "rich"` → Primitive Obsession。
7. **[judgement call]** `ui/index.html:125` 与 `ui/app.js:301-309` — 按钮文案与 title 各写一份，启动后即被 `syncLogMode` 覆盖，靠隐式调用顺序保持一致 → Duplicated Code。

## 四、Spec 轴（5 条）

1. **[实现有误]** `src-tauri/src/lib.rs:1454-1457` — 300ms watchdog 以 `std::process::exit(0)` 硬退，绕过 `exit_flush`（其会 flush+trim），末行日志与退出前裁剪可能丢失。
   *规格原文：「先写完本次登录日志，再从最旧的行开始裁剪」「每次登录结束/进程退出前裁剪」。*
2. **[实现有误]** `ui/app.js:177` — DONE 白名单只留「登录成功/已在线/结果/本轮总耗时」，而 `lib.rs:2627、2732` 用 DONE 标签写「自动登录终止（配置缺失）」「（无认证页参数）」，这类失败汇总在简洁视图被隐藏。
   *规格原文：「界面默认只显示错误、复检结果、关键操作与完成汇总」。*
3. **[超出范围]** `ui/app.js:54-57、667` — 用 `localStorage` 记住上次视图，切到「丰富」后再启动默认就不是简洁。
   *规格原文：「界面默认只显示错误、复检结果、关键操作与完成汇总，右上角可一键切到完整日志」。*
4. **[超出范围]** `src-tauri/src/lib.rs:1323-1331` — msiexec 额外加 `/l*v` 并在安装包旁落 `.install.log`，规格未要求且不清理。
   *规格原文：「.msi 走 msiexec /i /qn /norestart AUTOLAUNCHAPP=1」。*
5. **[缺失]** `ui/app.js:674-675` — 「复制」直接输出未脱敏全文并明示含调试信息。
   *规格原文：「复制日志前建议脱敏学号、IP、MAC、URL 查询参数」。*

## 五、交叉命中：watchdog 这一行

两轴在同一段代码上给出不同措辞、同一结论：

- Standards 关注「约定」：项目自己写了「所有退出点统一走 `exit_flush`」，这里绕开，等于让约定失效；
- Spec 关注「行为」：绕过 flush 的直接后果是末行丢失、裁剪跳过，违背日志规格。

**最小修法为什么会打架**：把 watchdog 里的 `std::process::exit(0)` 换成 `exit_flush(0)` 能同时满足两条，但 `exit_flush` 会先 `flush(1500ms)` 再 `trim_to_limit(800ms)`，最坏 2.3 秒，而安装器在 spawn 后几百毫秒就检查文件占用——等待会重新触发 Restart Manager，把 0.8.47→0.8.48 的 20 秒问题带回来。

**实际采用的方案**：把「同步落盘 + 裁剪」前移到 `launch_installer` 之前，watchdog 仍保持 300ms 硬退出。这样：

- flush/trim 的耗时发生在 msiexec 启动**之前**，不占用「安装器检查文件」的窗口；
- 历史日志（含本次登录/检查）保证落盘，退出前裁剪照做；
- spawn 之后写入的「启动 msiexec」「退出主程序」两行仍是异步尽力而为，正常情况下会落盘，极端情况下丢失也不影响诊断（msiexec 自身的 `.install.log` 有完整记录）。

## 六、已人工复核的三处

- `exit_flush` 的「所有退出点统一走这里」注释确实存在，且被第 1454 行绕开；
- DONE 标签写「自动登录终止（配置缺失）」的两处代码真实存在，且确实不匹配 `app.js:177` 的正则；
- `/l*v` 与 `.install.log` 落盘确实在 diff 里。

其余条目为子代理原报，未逐条验证。

## 七、处置状态

| 条目 | 状态 | 说明 |
|---|---|---|
| watchdog 绕开 flush / 丢末行与裁剪 | **已修** | flush(400ms) + trim(400ms) 前移到 `launch_installer` 之前；watchdog 保持硬退出 |
| DONE 白名单漏「自动登录终止」 | **已修** | `ui/app.js:177` 白名单加入「自动登录终止」；配置缺失、无认证页参数两类失败汇总恢复显示 |
| `localStorage` 记住视图 | 待确认 | 与「默认简洁」存在语义冲突；可改为仅本次会话记忆或提供「恢复默认」 |
| `.install.log` 不清理 | 不成立（撤回） | `cleanup_update_files` 在 GUI 启动时删除 update 目录中超过 24 小时的文件，安装包与 `.install.log` 一并回收；保留 24h 是排障窗口 |
| 复制未脱敏 | 待办 | 建议复制前对学号/IP/MAC/查询参数做掩码，或在设置里提供开关 |
| 安装退出路径无单测 | 接受 | 该路径依赖真实进程退出与安装器，单测收益低；以真机更新验证为准 |
| 前端规则三处散落 / 两处重复 | 待重构 | 不影响当前行为，列入后续可维护性改进 |
| `logMode` 裸字符串、按钮文案重复 | 待重构 | 同上 |

### 报告后修订（2026-12-02 17:30）

- **DONE 白名单**：`ui/app.js:177` 加入「自动登录终止」。真机日志里 `DONE` 的其余行（登录成功、结果：网络不通、当前已在线、本轮总耗时）原本就在白名单内；被藏掉的只有「自动登录终止（配置缺失 / 无认证页参数）」这两类失败汇总。
- **`.install.log` 清理**：复核确认 `cleanup_update_files` 由 GUI 启动时异步执行，会删除 `%LOCALAPPDATA%\iHBUT-Login\update` 下超过 24 小时的文件（旧安装包、`.install.log`、助手副本）。原报告「不清理」的判断不成立，已撤回。
- **未采纳**：`localStorage` 记忆视图——用户明确要求切换后保持，属产品取舍；`/l*v` 保留，24 小时内可用于定位安装慢。
- **未处理**：复制脱敏、前端规则三处散落、`logMode` 裸字符串等，列入可维护性待办。

## 附：原始报告（逐条转录）

### Standards

- **[硬伤]** `src-tauri/src/lib.rs:1454-1456` — watchdog 直接 `std::process::exit(0)`，绕过 `exit_flush`（flush + trim_to_limit），既违反该函数文档注释「所有退出点统一走这里」，也使更新路径不再裁剪到 2000 行；最后一行「退出主程序」很可能丢在异步队列里 → 依据 `lib.rs:3083-3097` 注释、docs 第 3 节 (b) 日志有界
- **[judgement call]** 全 diff — 安装退出路径改写、`logx.rs` 入队逻辑改写、`app.js` 新增约 120 行筛选与文案替换，均无对应单元测试 → 依据 README `cargo test` 测试惯例
- **[judgement call]** `ui/app.js:141-146、158-186、254-283` — 阶段标签对应的处理规则散在三处（配色 STAGE、筛选表 LOG_TAG_POLICY、文案正则 if 链），新增一个阶段要同步改三处 → Shotgun Surgery / Divergent Change
- **[judgement call]** `ui/app.js:198-210` 与 `236-240` — 「无时间戳即上一行续行」的判定写了两份，一份用 LINE_RE 匹配，一份用 m 为空判断 → Duplicated Code
- **[judgement call]** `ui/app.js:153` 与 `168、177` — 失败/不可达/超时/异常等错误关键词在 LOG_ERROR_RE 与 PROBE、WIFI 规则里重复维护 → Duplicated Code
- **[judgement call]** `ui/app.js:49-56、665-666` — logMode 用裸字符串 `simple`/`rich` 表示，读回只认 `=== "rich"` → Primitive Obsession
- **[judgement call]** `ui/index.html:125` 与 `ui/app.js:301-309` — 按钮文案与 title 各写一份，启动后即被 syncLogMode 覆盖，靠隐式调用顺序保持一致 → Duplicated Code

### Spec

- **[实现有误]** `src-tauri/src/lib.rs:1454-1457` — 300ms watchdog 以 `std::process::exit(0)` 硬退，绕过 `exit_flush`（其会 flush+trim），末行日志与退出前裁剪可能丢失 → 规格原文：「先写完本次登录日志，再从最旧的行开始裁剪」「每次登录结束/进程退出前裁剪」
- **[实现有误]** `ui/app.js:177` — DONE 白名单只留「登录成功/已在线/结果/本轮总耗时」，而 `lib.rs:2627、2732` 用 DONE 标签写「自动登录终止（配置缺失）」「（无认证页参数）」，这类失败汇总在简洁视图被隐藏 → 规格原文：「界面默认只显示错误、复检结果、关键操作与完成汇总」
- **[超出范围]** `ui/app.js:54-57、667` — 用 localStorage 记住上次视图，切到「丰富」后再启动默认就不是简洁 → 规格原文：「界面默认只显示错误、复检结果、关键操作与完成汇总，右上角可一键切到完整日志」
- **[超出范围]** `src-tauri/src/lib.rs:1323-1331` — msiexec 额外加 `/l*v` 并在安装包旁落 `.install.log`，规格未要求且不清理 → 规格原文：「.msi 走 msiexec /i /qn /norestart AUTOLAUNCHAPP=1」
- **[缺失]** `ui/app.js:674-675` — 「复制」直接输出未脱敏全文并明示含调试信息 → 规格原文：「复制日志前建议脱敏学号、IP、MAC、URL 查询参数」

### 审查者自述

> 我亲自核对过的三处：exit_flush 的「所有退出点统一走这里」注释确实存在且被 1454 行绕开；DONE 标签写「自动登录终止（配置缺失）」的两处代码真实存在，且确实不匹配 app.js:177 的正则；/l*v 与 .install.log 落盘确实在 diff 里。其余条目为子代理原报，我未逐条验证。

> 汇总：Standards 轴 7 条（1 硬伤，轴内最严重=更新退出路径绕开 exit_flush）；Spec 轴 5 条（轴内最严重=同一处的 300ms 硬退出会丢失末行日志并跳过裁剪）。两轴在 watchdog 这一行上各自独立命中，未合并排序。

> 顺便一句：这条最紧的线最小修法是把 watchdog 里的 `std::process::exit(0)` 换成 `exit_flush(0)` —— 但那会重新引入 flush 等待，和「赶在安装器检查前释放 exe」的初衷冲突。真正要做的是在 `launch_installer` 之前先把日志同步落盘一次。要动我的话可以按这个方向改。
