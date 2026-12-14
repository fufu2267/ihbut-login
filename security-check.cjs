// 无安装、无真实登录的安全回归检查。
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const crypto = require('node:crypto');
const root = __dirname;
const read = p => fs.readFileSync(path.join(root, p), 'utf8');
const js = read('ui/app.js');
const html = read('ui/index.html');
const config = JSON.parse(read('src-tauri/tauri.conf.json'));
assert(!config.app.security.csp.includes('unsafe-inline'));
assert(!/<script\s*>|<style\s*>|\son\w+=|\sstyle=/i.test(html));
assert(html.includes('src="app.js"') && html.includes('href="app.css"'));
const rust = read('src-tauri/src/lib.rs');
assert(rust.includes('fn get_saved_password() -> String'));
assert(rust.includes('            get_saved_password,'));
assert(js.includes('await fillSavedPassword(state);'));
assert(html.includes('type="password" placeholder="请输入密码"'));
assert(!read('src-tauri/src/lib.rs').includes('run_apply_update'));

// 切片前先确认起止标记都存在：改名或换行时立即失败，而不是悄悄测到一段空代码
function sliceBetween(source, startToken, endToken, label) {
  const start = source.indexOf(startToken);
  assert(start >= 0, `${label}：找不到起点 ${startToken}`);
  const end = source.indexOf(endToken, start + startToken.length);
  assert(end > start, `${label}：找不到终点 ${endToken}`);
  return source.slice(start, end);
}

const passwordInteraction = sliceBetween(js, 'el.user.addEventListener("input"', '\nel.logout.onclick', '密码交互');
const eye = sliceBetween(js, 'el.eye.onclick =', '\nel.login.onclick', '密码显隐');
const uid = sliceBetween(js, 'function uidOf(', '\nel.user.addEventListener', '账号归一化');
const login = sliceBetween(js, 'el.login.onclick =', '// 表单只有一个动作', '登录按钮');
assert(passwordInteraction.includes('el.user.addEventListener("input"'));
assert(eye.includes('el.eye.onclick ='));
assert(uid.includes('function uidOf('));
assert(login.includes('el.login.onclick ='));
const calls = [];
const input = value => ({ value, listeners: {}, addEventListener(event, fn) { this.listeners[event] = fn; } });
const el = { pwd: input(''), user: input('20250001'), op: { value: 'YD' }, login: {}, eye: {} };
el.pwd.type = 'password';
el.pwd.select = () => { el.pwd.selected = true; };
const state = { username: '20250001', passwordSaved: true };
const sandbox = { el, state, document: { activeElement: null }, suffixOperator: () => null,
  userEdited: false, opEdited: false, pwdEdited: false, pwdAutoUser: '', formRevision: 0,
  invoke: async () => 'synthetic-test-password',
  setMsg: () => {}, call: (...args) => calls.push(args) };
vm.createContext(sandbox);
vm.runInContext(uid + passwordInteraction + eye + login, sandbox);
el.login.onclick();
assert.equal(calls.at(-1)[1].password, '');
async function checkPassword() {
  await vm.runInContext('fillSavedPassword(state)', sandbox);
  assert.equal(el.pwd.value, 'synthetic-test-password');
  assert.equal(el.pwd.type, 'password');
  el.eye.onclick();
  assert.equal(el.pwd.type, 'text');
  assert.equal(el.eye.textContent, '隐藏');
  el.eye.onclick();
  assert.equal(el.pwd.type, 'password');
  assert.equal(el.eye.textContent, '显示');
  el.pwd.listeners.focus();
  assert(el.pwd.selected);
  el.user.value = '20250001@cmcc';
  el.user.listeners.input();
  assert.equal(el.pwd.value, 'synthetic-test-password');
  el.user.value = '20250002';
  el.user.listeners.input();
  assert.equal(el.pwd.value, '');
  await vm.runInContext('fillSavedPassword(state)', sandbox);
  assert.equal(el.pwd.value, '');
  el.user.value = state.username;
  let resolve;
  sandbox.invoke = () => new Promise(r => { resolve = r; });
  const pending = vm.runInContext('fillSavedPassword(state)', sandbox);
  el.pwd.value = 'new-input';
  el.pwd.listeners.input();
  resolve('synthetic-test-password');
  await pending;
  assert.equal(el.pwd.value, 'new-input');
  el.login.onclick();
  assert.equal(calls.at(-1)[1].password, 'new-input');
  sandbox.pwdEdited = false;
  el.pwd.value = '';
  sandbox.invoke = async () => 'synthetic-test-password';
  sandbox.document.activeElement = el.pwd;
  await vm.runInContext('fillSavedPassword(state)', sandbox);
  assert.equal(el.pwd.value, '');
  sandbox.document.activeElement = null;
  sandbox.invoke = async () => { throw new Error('模拟读取失败'); };
  await vm.runInContext('fillSavedPassword(state)', sandbox);
  assert.equal(el.pwd.value, '');
}
checkPassword().then(() => console.log('密码回归通过：回填、显隐、聚焦全选、账号切换、编辑竞态及读取失败。')).catch(error => {
  console.error(error);
  process.exitCode = 1;
});

// 复制日志的脱敏：只影响剪贴板内容，app.log 必须保持原值可排查。
const redactCode = sliceBetween(js, 'const RAW_KEY', '// 条数菜单', '复制脱敏');
const redactBox = { el: { logpath: { textContent: 'C:\\Users\\someone\\AppData\\Local\\iHBUT-Login\\app.log' } } };
vm.createContext(redactBox);
vm.runInContext(redactCode, redactBox);
const redact = (line) => vm.runInContext('redactLine' + '(' + JSON.stringify(line) + ')', redactBox);
assert.equal(redact('[STATUS ] result=success userId=20250000000 service=移动'),
  '[STATUS ] result=success userId=2025*** service=移动');
assert.equal(redact('[STATUS ] ip=10.9.1.2'), '[STATUS ] ip=10.9.*.*');
assert.equal(redact('wlanparameter=00-11-22-33-44-55'), 'wlanparameter=00-11-22-**-**-**');
// 占位全零 MAC 正是登录失败的根因，必须原样留下
assert.equal(redact('wlanparameter=00-00-00-00-00-00'), 'wlanparameter=00-00-00-00-00-00');
assert.equal(redact('广播 ff-ff-ff-ff-ff-ff 不改'), '广播 ff-ff-ff-ff-ff-ff 不改');
// 时间戳与版本号不能被当成学号或地址
assert.equal(redact('[2026-12-03 14:00:01.123] [START  ] v1.0.3'), '[2026-12-03 14:00:01.123] [START  ] v1.0.3');
assert.equal(redact('"C:\\Users\\someone\\AppData\\Local\\iHBUT Login\\ihbut-login.exe" --check'),
  '"C:\\Users\\***\\AppData\\Local\\iHBUT Login\\ihbut-login.exe" --check');
// 启动行的"用户="是 Windows 账户名，不在任何路径里，必须单独盖
assert.equal(redact('[START  ] 用户=fu 系统=windows'), '[START  ] 用户=*** 系统=windows');
// 参数行经 JSON 转义后是双反斜杠，早前的规则只认单反斜杠，漏了真实用户名。
// 这里用 String.fromCharCode(92) 拼反斜杠，避免源码里出现转义层数的问题。
const BS = String.fromCharCode(92);
const escPath = `C:${BS}${BS}Users${BS}${BS}fu${BS}${BS}AppData`;
const escLine = `参数=["${escPath}${BS}${BS}Local${BS}${BS}ihbut-login.exe", "--check"]`;
const escRedacted = redact(escLine);
assert(!escRedacted.includes("fu"), "双反斜杠路径里的用户名也要盖掉");
assert(escRedacted.includes("***"), "双反斜杠路径应保留路径结构、只盖用户名");
// RSA 行里的 MAC 提示值要盖掉，长度信息可留
assert.equal(
  redact('[RSA    ] 明文 17 字符（reverse(密码>MAC提示111111111)）→ 密文 256 字符 / 1 块（RSA 0ms）'),
  '[RSA    ] 明文 17 字符（reverse(密码>MAC提示***)）→ 密文 256 字符 / 1 块（RSA 0ms）',
);
const copied = redactBox.buildCopyText([
  '[2026-12-03 14:00:01.123] [LOGIN  ] userId=20250000000 ip=10.9.1.2',
  '[2026-12-03 14:00:02.000] [VERIFY ] 第 1/12 次 result=wait',
  '[2026-12-03 14:00:03.000] [DONE   ] 成功',
], 2, true);
assert.equal(copied.kept, 2);
assert.equal(copied.dropped, 1);
assert(!copied.text.includes('20250000000'), '复制的日志不能带完整学号');
assert(!copied.text.includes('10.9.1.2'), '复制的日志不能带完整地址');
assert(copied.text.includes('已省略更早 1 行'));
assert(copied.text.includes('复制时已脱敏'));
const rawCopy = redactBox.buildCopyText(['[x] userId=20250000000'], 0, false);
assert(rawCopy.text.includes('20250000000'), '显式要求原样时必须给原值');
assert(!rawCopy.text.includes('已脱敏'), '原样复制不该多出脱敏说明');

// 签名工具不在本仓库；缺失时跳过这组断言
if (fs.existsSync(path.join(root, 'update-site/sign-manifest.cjs'))) {
  const { signManifest } = require('./update-site/sign-manifest.cjs');
  // 测试密钥只在内存生成，不落盘，也不用于客户端信任配置。
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  const pem = privateKey.export({ type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase: 'test-only' });
  const publicHex = publicKey.export({ type: 'spki', format: 'der' }).subarray(-32).toString('hex');
  const installer = Buffer.from('test installer bytes');
  const manifest = Buffer.from(JSON.stringify({ version: '1.0.0', url: 'https://example.invalid/setup.exe',
    sha256: crypto.createHash('sha256').update(installer).digest('hex') }));
  const signature = signManifest(manifest, installer, pem, 'test-only', publicHex);
  assert(crypto.verify(null, manifest, publicKey, Buffer.from(signature.trim(), 'hex')));
  assert(!crypto.verify(null, Buffer.concat([manifest, Buffer.from(' ')]), publicKey, Buffer.from(signature.trim(), 'hex')));
  assert.throws(() => signManifest(manifest, Buffer.from('wrong'), pem, 'test-only', publicHex));
  assert.throws(() => signManifest(manifest, installer, pem, 'test-only', '00'.repeat(32)));
  assert.throws(() => signManifest(manifest, installer, privateKey.export({ type: 'pkcs8', format: 'pem' }), 'test-only', publicHex));
  assert.throws(() => signManifest(manifest, installer, pem, '', publicHex));
}
// 只允许产出 MSI：NSIS 已下线，避免裸跑 tauri build 得到“上游不收”的回退安装器
assert.deepEqual(config.bundle.targets, ['msi']);
assert(!config.bundle.windows || !config.bundle.windows.nsis, '不应再保留 NSIS 配置');
assert(!fs.existsSync(path.join(root, 'src-tauri/installer-hooks.nsh')), 'installer-hooks.nsh 已随 NSIS 一并删除');

// NSIS 只是回退安装器；线上分发的是 build-msi.js 二次加工的 perUser MSI。
// 这里直接检查发布脚本的关键替换，避免“安全脚本全绿、但没检查真正产物”。
const buildMsi = read('tools/build-msi.js');
for (const marker of [
  'InstallScope="perMachine"',
  'InstallScope="perUser"',
  'ALLUSERS',
  'MSIINSTALLPERUSER',
  'AUTOLAUNCHAPP',
  'LaunchApplication',
  'CleanupAutostart',
  '生成物缺少关键片段',
]) {
  assert(buildMsi.includes(marker), `build-msi.js 缺少关键步骤：${marker}`);
}

// 构建目录存在时，连生成物一起校验；干净检出则跳过。
const peruserPath = path.join(root, 'src-tauri', 'target', 'release', 'wix', 'x64', 'peruser.wxs');
if (fs.existsSync(peruserPath)) {
  const wxs = fs.readFileSync(peruserPath, 'utf8');
  assert(wxs.includes('InstallScope="perUser"'));
  assert(wxs.includes('<Custom Action="LaunchApplication" After="InstallFinalize">AUTOLAUNCHAPP</Custom>'));
  assert(!wxs.includes('DownloadAndInvokeBootstrapper'));
}
// ---- 前端渲染：转义函数与 innerHTML 唯一入口 ----
{
  const escCode = sliceBetween(js, 'function esc(s) {', 'function setHTML', '转义函数');
  const box = { String };
  vm.createContext(box);
  vm.runInContext(escCode, box);
  const esc = (v) => vm.runInContext('esc(' + JSON.stringify(v) + ')', box);
  assert.equal(esc('<img src=x onerror=1>'), '&lt;img src=x onerror=1&gt;');
  assert.equal(esc(`a'b"c&d`), 'a&#39;b&quot;c&amp;d');
  assert.equal(esc(123), '123');
  // `.innerHTML =` 只允许出现在 setHTML 里；注释行不算
  const assignments = js.split('\n').filter((l) => /^\s*[\w.$]+\.innerHTML\s*=/.test(l));
  assert.equal(assignments.length, 1, '新增 innerHTML 赋值请走 setHTML 或改用 textContent');
  assert(assignments[0].includes('el.innerHTML = html'), '唯一允许的赋值应在 setHTML 内');
}

const signedPart = fs.existsSync(path.join(root, 'update-site/sign-manifest.cjs'))
  ? '发布签名及拒绝分支、'
  : '（公开树无签名工具，跳过验签断言）、';
console.log(`安全回归通过：CSP 资源结构、密码留空/编辑、复制脱敏、${signedPart}卸载升级保护。`);
