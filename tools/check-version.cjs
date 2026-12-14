#!/usr/bin/env node
/**
 * 版本号一致性检查。
 *
 * 版本号是发布链上的单一事实来源：`src-tauri/Cargo.toml` 一改，安装包文件名、
 * 更新清单、界面显示的版本全都跟着变。漏改任何一处，客户端就会去下载一个
 * 不存在的文件，而且只有真实用户更新时才会发现。
 *
 * 用法：node tools/check-version.cjs
 * 退出码：0 = 一致；1 = 存在不一致
 */
"use strict";

const fs = require("fs");
const path = require("path");

const root = path.resolve(__dirname, "..");
const errors = [];
const warnings = [];

const read = (rel) => fs.readFileSync(path.join(root, rel), "utf8");

// ---- 1. Cargo.toml：唯一事实来源 ----
let version = null;
try {
  const toml = read("src-tauri/Cargo.toml");
  // 只取 [package] 段里的第一个 version，避免误匹配 [dependencies] 里的版本
  const pkgStart = toml.indexOf("[package]");
  const pkgEnd = toml.indexOf("[", pkgStart + 1);
  const section = toml.slice(pkgStart, pkgEnd > 0 ? pkgEnd : undefined);
  const m = section.match(/^version\s*=\s*"([^"]+)"/m);
  if (m) version = m[1];
  else errors.push("src-tauri/Cargo.toml 的 [package] 段找不到 version");
} catch (e) {
  errors.push("读不到 src-tauri/Cargo.toml：" + e.message);
}

if (version) {
  console.log("基准版本（Cargo.toml）:", version);

  // ---- 2. Cargo.lock 必须已同步（cargo build 会自动写，忘了提交就会不一致）----
  try {
    const lock = read("src-tauri/Cargo.lock");
    const block = lock.split("[[package]]").find((b) => /name\s*=\s*"ihbut-login"/.test(b));
    if (!block) {
      warnings.push("Cargo.lock 里没有 ihbut-login 条目，跳过");
    } else {
      const lm = block.match(/version\s*=\s*"([^"]+)"/);
      if (lm && lm[1] !== version) {
        errors.push(`Cargo.lock 记录的是 ${lm[1]}，与 Cargo.toml 的 ${version} 不一致（跑一次 cargo build 再提交）`);
      }
    }
  } catch (e) {
    warnings.push("读不到 src-tauri/Cargo.lock：" + e.message);
  }

  // ---- 3. tauri.conf.json：不写则继承 Cargo.toml，写了就必须一致 ----
  try {
    const conf = JSON.parse(read("src-tauri/tauri.conf.json"));
    if (conf.version && conf.version !== version) {
      errors.push(`tauri.conf.json 的 version=${conf.version}，与 Cargo.toml 的 ${version} 不一致`);
    }
  } catch (e) {
    errors.push("解析 src-tauri/tauri.conf.json 失败：" + e.message);
  }

  // ---- 4. update-site/version.json：更新清单 ----
  const updPath = "update-site/version.json";
  if (!fs.existsSync(path.join(root, updPath))) {
    warnings.push(`${updPath} 不存在，跳过`);
  } else {
    try {
      const upd = JSON.parse(read(updPath));
      if (upd.version !== version) {
        errors.push(`${updPath} 的 version=${upd.version}，与 Cargo.toml 的 ${version} 不一致`);
      }
      if (typeof upd.url !== "string" || !upd.url) {
        errors.push(`${updPath} 缺少 url`);
      } else {
        if (!upd.url.startsWith("https://")) {
          errors.push(`${updPath} 的 url 必须是 https（0.8.1 起强制）`);
        }
        if (!upd.url.includes(version)) {
          errors.push(`${updPath} 的 url 里不含版本号 ${version}，客户端会下载到旧包：${upd.url}`);
        }
      }
      if (!/^[0-9a-f]{64}$/.test(upd.sha256 || "")) {
        errors.push(`${updPath} 的 sha256 必须是 64 位小写十六进制`);
      }
      if (!upd.notes || !String(upd.notes).trim()) {
        warnings.push(`${updPath} 的 notes 为空，更新弹窗里不会显示改动说明`);
      }
    } catch (e) {
      errors.push(`解析 ${updPath} 失败：${e.message}`);
    }
  }

  // ---- 5. README 的安装说明应指向当前版本 ----
  try {
    const readme = read("README.md");
    const m = readme.match(/"version"\s*:\s*"([^"]+)"[\s\S]{0,200}?"url"\s*:\s*"([^"]+)"/);
    if (m && m[1] !== version && !m[1].includes("<")) {
      warnings.push(`README 的 version.json 示例还是 ${m[1]}，建议同步为 ${version}`);
    }
  } catch (e) {
    warnings.push("读不到 README.md：" + e.message);
  }
}

// ---- 输出 ----
for (const w of warnings) console.log("  ! " + w);
if (errors.length) {
  for (const e of errors) console.error("  x " + e);
  console.error(`\n版本号一致性检查失败：${errors.length} 项`);
  process.exit(1);
}
console.log("版本号一致性检查通过" + (warnings.length ? `（${warnings.length} 条提示）` : ""));
