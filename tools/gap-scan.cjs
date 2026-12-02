const fs = require("fs");
const path = process.env.LOCALAPPDATA + "/iHBUT-Login/app.log";
const lines = fs.readFileSync(path, "utf8").split(/\r?\n/);
const re = /^\[(\d{4})-(\d{2})-(\d{2}) (\d{2}):(\d{2}):(\d{2})\.(\d{3})\]/;
function ts(line) {
  const m = re.exec(line);
  if (!m) return null;
  return Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6], +m[7]);
}
const pairs = [
  ["SESSION] 使用缓存接入参数", "=== 第 1 轮 ==="],
  ["SESSION] wlanuserip", "=== 第 1 轮 ==="],
  ["=== 第 1 轮 ===", "SESSION] GET"],
  ["PAGEINFO] 响应", "PAGEINFO] passwordEncrypt"],
  ["STATUS ] result=", "SESSION]"],
];
for (const [a, b] of pairs) {
  console.log("=== [" + a + "]  ->  [" + b + "] ===");
  let n = 0;
  for (let i = 0; i < lines.length - 1; i++) {
    if (lines[i].includes(a) && lines[i + 1].includes(b)) {
      const d = ts(lines[i + 1]) - ts(lines[i]);
      if (d >= 50) {
        console.log("  " + lines[i].slice(1, 20) + "  " + String(d).padStart(5) + "ms");
        n++;
      }
    }
  }
  if (!n) console.log("  (无 >=50ms 的相邻对)");
}
