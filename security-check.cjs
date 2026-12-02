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
const hooks = read('src-tauri/installer-hooks.nsh');
assert(hooks.includes('$UpdateMode <> 1'));
assert(hooks.includes('"$SYSDIR\\schtasks.exe" /Delete /TN "iHBUT Login" /F'));
assert.equal(config.bundle.windows.nsis.installMode, 'currentUser');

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
console.log('安全回归通过：CSP 资源结构、密码留空/编辑、发布签名及拒绝分支、卸载升级保护。');
