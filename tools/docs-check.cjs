// 文档一致性检查：把「文档里说的话」钉在代码上。
//
// 起因是一批已经过期的陈述：文档写「当前 1.0.0 / 141 项测试 / 更新源仍是 pages.dev /
// 日志偶发丢行 / 复制不脱敏 / 没有 CI」，而代码里这六条全都变了。没人读得出来哪句是旧的，
// 智能体更读不出来——它会照着旧陈述去"修"已经修好的东西。
//
// 所以这里不做文风检查，只做一件事：凡是能从代码里读出来的事实，文档不许自己写一份。
// 要么不写，要么必须与代码逐字一致。真值来源全部在下面 resolve() 里，报错会指出该改哪边。
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const root = path.join(__dirname, "..");
const read = (p) => fs.readFileSync(path.join(root, p), "utf8");
const exists = (p) => fs.existsSync(path.join(root, p));

function must(source, pattern, what) {
  const m = source.match(pattern);
  assert(m, `解析失败：${what}（正则 ${pattern}）——若是有意重命名，请同步 tools/docs-check.cjs`);
  return m[1];
}

// ---- 真值来源：全部从代码里读，不接受文档自述 ----
const cargo = read("src-tauri/Cargo.toml");
const version = must(cargo, /^version = "([^"]+)"/m, "Cargo.toml 的 package.version");

const configRs = read("src-tauri/src/config.rs");
const updateUrl = must(configRs, /pub const UPDATE_URL: &str = "([^"]+)"/, "config.rs 的 UPDATE_URL");
const legacyUrl = must(
  configRs,
  /pub const LEGACY_UPDATE_URL: &str = "([^"]+)"/,
  "config.rs 的 LEGACY_UPDATE_URL",
);

const wifiRs = read("src-tauri/src/wifi.rs");
const scanBudgetMs = must(
  wifiRs,
  /const NATIVE_WAIT_TOTAL: Duration = Duration::from_millis\((\d+)\)/,
  "wifi.rs 的 NATIVE_WAIT_TOTAL",
);
const scanRounds = must(wifiRs, /const SCAN_ROUNDS: usize = (\d+)/, "wifi.rs 的 SCAN_ROUNDS");

const logxRs = read("src-tauri/src/logx.rs");
const maxLines = must(logxRs, /pub const MAX_LINES: usize = (\d+)/, "logx.rs 的 MAX_LINES");

const appJs = read("ui/app.js");
const logPage = must(appJs, /const LOG_PAGE = (\d+)/, "ui/app.js 的 LOG_PAGE");
const copyDefault = must(appJs, /const COPY_DEFAULT = (\d+)/, "ui/app.js 的 COPY_DEFAULT");

// 面向智能体/用户的文本（CHANGELOG 是历史记录，允许出现旧数字）
const prose = ["README.md", "SECURITY.md", "AGENTS.md"]
  .filter(exists)
  .map((p) => ({ p, text: read(p) }));
// 可选：额外检查某个目录下的 md。用 --dir 指定，未指定时只查上面三个文件。
const dirIdx = process.argv.indexOf("--dir");
const extraDir = dirIdx > 0 ? process.argv[dirIdx + 1] : null;
// --skip <正则>：文件名命中则跳过（一次性证据类文档允许出现历史数字）
const skipIdx = process.argv.indexOf("--skip");
const skipRe = skipIdx > 0 ? new RegExp(process.argv[skipIdx + 1]) : null;
if (extraDir) {
  const abs = path.join(root, extraDir);
  if (fs.existsSync(abs)) {
    for (const f of fs.readdirSync(abs)) {
      if (!f.endsWith(".md")) continue;
      if (skipRe && skipRe.test(f)) continue;
      prose.push({ p: `${extraDir}/${f}`, text: read(`${extraDir}/${f}`) });
    }
  }
}

const failures = [];
const fail = (file, rule, detail) => failures.push({ file, rule, detail });

// ---- 1. 不许手写可被计数的测试数量 ----
// 这类数字每加一个测试就过期，而"有多少测试"用一条命令就能问出来。
for (const { p, text } of prose) {
  const hit = text.match(/\d+\s*(?:个|项)\s*(?:单元)?测试/);
  if (hit) {
    fail(p, "测试数量写死", `出现「${hit[0]}」——请改成命令（cargo test），不要写数字`);
  }
}

// ---- 2. README 里的版本号必须等于 Cargo.toml ----
// 只查两处真正会误导人的：清单示例里的 version、安装包文件名里的版本。
// 正文提到历史版本（"从 1.0.3 起"）是事实，不拦。
if (exists("README.md")) {
  const readme = read("README.md");
  for (const m of readme.matchAll(/"version":\s*"(\d+\.\d+\.\d+)"/g)) {
    if (m[1] !== version) {
      fail("README.md", "版本号漂移", `清单示例写 ${m[1]}，Cargo.toml 是 ${version}`);
    }
  }
  for (const m of readme.matchAll(/ihbut-login-(\d+\.\d+\.\d+)-/g)) {
    if (m[1] !== version) {
      fail("README.md", "版本号漂移", `安装包文件名写 ${m[1]}，Cargo.toml 是 ${version}`);
    }
  }
}

// ---- 3. 文档里的更新源必须就是代码里的那两个 ----
const urlRe = /https:\/\/[^\s"'`）)]+\/version\.json/g;
const isPlaceholder = (u) => /你的|备用地址|example\.com|\/\/x\//.test(u);
for (const { p, text } of prose) {
  for (const m of text.matchAll(urlRe)) {
    if (isPlaceholder(m[0])) continue;
    if (m[0] !== updateUrl && m[0] !== legacyUrl) {
      fail(p, "更新源漂移", `文档写 ${m[0]}；代码默认是 ${updateUrl}，回退是 ${legacyUrl}`);
    }
  }
}

// ---- 4. 文档提到的扫描预算必须等于代码常量 ----
for (const { p, text } of prose) {
  for (const m of text.matchAll(/扫描\s*(\d{3,4})\s*ms/g)) {
    const n = m[1];
    if (n !== scanBudgetMs) {
      fail(p, "扫描预算漂移", `文档写 ${n}ms，wifi.rs 是 ${scanBudgetMs}ms（共 ${scanRounds} 轮）`);
    }
  }
}

// ---- 5. 日志保留口径必须等于代码 ----
for (const { p, text } of prose) {
  for (const m of text.matchAll(/保留(?:最近)?\s*(\d+)\s*行|(\d+)\s*行上限|上限\s*(\d+)\s*行/g)) {
    const n = m[1] || m[2] || m[3];
    if (n !== maxLines) {
      fail(p, "日志上限漂移", `文档写 ${n} 行，logx.rs 的 MAX_LINES 是 ${maxLines}`);
    }
  }
  for (const m of text.matchAll(/默认\s*(\d+)\s*行/g)) {
    if (m[1] !== logPage) {
      fail(p, "界面默认行数漂移", `文档写 ${m[1]} 行，ui/app.js 的 LOG_PAGE 是 ${logPage}`);
    }
  }
}

// ---- 6. 安全声明必须与凭据的实际流向一致 ----
// 这是本项目真实踩过的坑：SECURITY.md 曾写「密码不会回传前端」，
// 而代码里 get_saved_password 把明文交给 WebView 回填。说反了比不说更糟。
const libRs = read("src-tauri/src/lib.rs");
const passwordGoesToFrontend =
  libRs.includes("fn get_saved_password()") && appJs.includes("await fillSavedPassword(state)");
if (passwordGoesToFrontend && exists("SECURITY.md")) {
  const sec = read("SECURITY.md");
  for (const claim of ["不会回传前端", "不返回前端", "不回传前端"]) {
    if (sec.includes(claim)) {
      fail("SECURITY.md", "安全声明与代码相反", `写着「${claim}」，但 get_saved_password 会把明文交给界面回填`);
    }
  }
  if (!sec.includes("get_saved_password")) {
    fail("SECURITY.md", "缺少凭据流向说明", "必须在敏感数据表里写明密码会回填到 WebView");
  }
}

// ---- 7. 联网行为清单必须包含匿名统计 ----
const reportJs = exists("functions/api/report.js") ? read("functions/api/report.js") : "";
if (reportJs && exists("SECURITY.md")) {
  const sec = read("SECURITY.md");
  if (/不联网上传任何数据|不上传任何数据/.test(sec) && !/统计/.test(sec)) {
    fail("SECURITY.md", "联网行为漏项", "代码里有统计上报，文档却说「不上传任何数据」");
  }
  if (!/统计/.test(sec)) {
    fail("SECURITY.md", "联网行为漏项", "必须列出匿名统计这一个对外请求");
  }
}

// ---- 9. 各家工具的入口文件只能是指针，不许复制正文 ----
// CLAUDE.md / .cursorrules / GEMINI.md 等只是"路标"，内容一份就够（AGENTS.md）。
// 一旦有人往里抄正文，就会出现两套规则、各说各话。
for (const f of [
  "CLAUDE.md",
  ".cursorrules",
  ".cursor/rules/project.mdc",
  "GEMINI.md",
  ".github/copilot-instructions.md",
]) {
  if (!exists(f)) continue;
  const body = read(f);
  if (!body.includes("AGENTS.md")) {
    fail(f, "入口文件失联", "必须指向 AGENTS.md，否则读它的人拿不到真正的约束");
  }
  const bytes = Buffer.byteLength(body, "utf8");
  if (bytes > 600) {
    fail(f, "入口文件抄了正文", `${bytes} 字节，超过 600——只留路标，正文放 AGENTS.md`);
  }
}

if (failures.length) {
  console.error(`文档与代码不一致（${failures.length} 处）：\n`);
  for (const f of failures) {
    console.error(`  [${f.rule}] ${f.file}\n    ${f.detail}`);
  }
  console.error(
    "\n原则：能从代码读出的事实，文档不要自己写一份。" +
      `当前真值：版本 ${version} / 扫描预算 ${scanBudgetMs}ms×${scanRounds} / 日志 ${maxLines} 行 / 界面 ${logPage} 行 / 默认更新源 ${updateUrl}`,
  );
  process.exit(1);
}

console.log(
  `文档一致性通过：版本 ${version}、扫描 ${scanBudgetMs}ms×${scanRounds}、日志 ${maxLines} 行、` +
    `界面 ${logPage} 行、复制默认 ${copyDefault} 行、更新源 ${updateUrl}`,
);
