#!/usr/bin/env node
/**
 * 把 Tauri 生成的 perMachine MSI 改成 perUser 版本。
 *
 * 为什么需要这个脚本：Tauri 每次 build 都会重新生成 src-tauri/target/release/wix/x64/main.wxs，
 * 手工改的内容会被覆盖。所以把改造固化成后处理步骤：
 *
 *   1. InstallScope: perMachine -> perUser      （装到用户目录，不需要管理员，不弹 UAC）
 *   2. 安装目录: ProgramFiles -> LocalAppData   （与旧 NSIS 版同路径，升级无缝）
 *   3. 补 ALLUSERS=2 + MSIINSTALLPERUSER=1      （MSI 规范要求的成对属性）
 *   4. AUTOLAUNCHAPP 条件去掉 "NOT Installed"    （升级时也要自动拉起新版本，自更新依赖它）
 *   5. Path 组件 KeyPath 改挂 HKCU 注册表        （perUser 下 ICE38 不允许用文件当 KeyPath）
 *   6. 加清理组件：删掉旧 NSIS 版的卸载注册项和 uninstall.exe（避免"应用和功能"里两条记录）
 *
 * 用法（先跑 npx tauri build --bundles msi 生成 main.wxs）：
 *   node tools/build-msi.js [--out <目标 msi 路径>]
 */
const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');

const ROOT = path.resolve(__dirname, '..');
const WIXDIR = path.join(ROOT, 'src-tauri', 'target', 'release', 'wix', 'x64');
const SRC = path.join(WIXDIR, 'main.wxs');
const DST = path.join(WIXDIR, 'peruser.wxs');

function fail(msg) {
  console.error(`\n✗ ${msg}\n`);
  process.exit(1);
}

function replaceOnce(text, from, to, label) {
  const n = text.split(from).length - 1;
  if (n !== 1) fail(`${label}：期望匹配 1 处，实际 ${n} 处`);
  return text.replace(from, to);
}

if (!fs.existsSync(SRC)) {
  fail(`找不到 ${SRC}\n  请先运行：npx tauri build --bundles msi`);
}

// 统一成 LF，否则下面的字符串匹配会被 CRLF 打断
let wxs = fs.readFileSync(SRC, 'utf8').replace(/\r\n/g, '\n');
const version = (wxs.match(/Version="([\d.]+)"/) || [])[1] || '0.0.0';

// 1. perMachine -> perUser
wxs = replaceOnce(wxs, 'InstallScope="perMachine"', 'InstallScope="perUser"', 'InstallScope');

// 2. 安装目录改到 LocalAppDataFolder（与旧 NSIS 版保持同一路径）
wxs = replaceOnce(
  wxs,
  `            <Directory Id="$(var.PlatformProgramFilesFolder)" Name="PFiles">
                <Directory Id="INSTALLDIR" Name="iHBUT Login"/>
            </Directory>`,
  `            <Directory Id="LocalAppDataFolder">
                <Directory Id="INSTALLDIR" Name="iHBUT Login"/>
            </Directory>`,
  '安装目录'
);

// 3. 补 perUser 属性
wxs = replaceOnce(
  wxs,
  '<Property Id="REINSTALLMODE" Value="amus" />',
  `<Property Id="REINSTALLMODE" Value="amus" />
        <Property Id="ALLUSERS" Value="2" />
        <Property Id="MSIINSTALLPERUSER" Value="1" />`,
  'perUser 属性'
);

// 4. 升级时也自动启动（否则自更新装完程序不会自己回来）
wxs = replaceOnce(
  wxs,
  '<Custom Action="LaunchApplication" After="InstallFinalize">AUTOLAUNCHAPP AND NOT Installed</Custom>',
  '<Custom Action="LaunchApplication" After="InstallFinalize">AUTOLAUNCHAPP</Custom>',
  'AUTOLAUNCHAPP 条件'
);

// 5. Path 组件的 KeyPath 从文件改成 HKCU 注册表值（perUser 下 ICE38 的硬性要求）
const pathComp = wxs.match(/<Component Id="Path"[^>]*>[\s\S]*?<\/Component>/);
if (!pathComp) fail('找不到 Path 组件');
let fixed = pathComp[0].replace(/\s+KeyPath="yes"/, '');
if (/KeyPath="yes"/.test(fixed.split('<File')[1] || '')) fail('Path 组件的 File KeyPath 未移除');
fixed = fixed.replace(
  /(<File[^>]*\/>)/,
  '$1\n                <RegistryValue Root="HKCU" Key="Software\\edu\\iHBUT Login" Name="MainBinary" Type="integer" Value="1" KeyPath="yes"/>'
);
if (!fixed.includes('Name="MainBinary"')) fail('Path 组件 KeyPath 替换失败');
wxs = wxs.replace(pathComp[0], fixed);

// 5b. 其它"只有 File"的组件也补 HKCU KeyPath。
//     Tauri 会给每个附带二进制单独生成组件（2026-12-03 起多了一个
//     ihbut_login_lib.dll），perUser 安装下这些组件的文件 KeyPath 同样会被
//     ICE38 拒绝。逐个手工写死不可维护，这里统一兜住。
const KEY_ROOT = 'Software\\edu\\iHBUT Login';
let patchedComponents = 0;
wxs = wxs.replace(
  /<Component Id="([^"]+)"([^>]*)>\s*(<File\b[^>]*?\/>)\s*<\/Component>/g,
  (all, id, attrs, file) => {
    patchedComponents += 1;
    const cleanAttrs = attrs.replace(/\s+KeyPath="yes"/, '');
    const keyPath = `\n                <RegistryValue Root="HKCU" Key="${KEY_ROOT}" Name="${id}" Type="integer" Value="1" KeyPath="yes"/>`;
    return `<Component Id="${id}"${cleanAttrs}>\n                ${file}${keyPath}\n            </Component>`;
  }
);

// 6. 迁移清理：删掉旧 NSIS 版的卸载注册项与残留 uninstall.exe
//    旧 NSIS 版的卸载项固定在 HKCU\...\Uninstall\iHBUT Login（已在实机确认）。
//    RemoveFile 在 InstallFiles 之后执行，只删 uninstall.exe，不会碰刚装进去的主程序。
const cleanupComp = `
            <Component Id="CleanupNsis" Guid="8E3F5A21-6B4C-4D7E-9F10-2C3D4E5F6A7B" Win64="$(var.Win64)">
                <RemoveRegistryKey Root="HKCU" Key="Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\iHBUT Login" Action="removeOnInstall" />
                <RemoveFile Id="RemoveNsisUninstaller" Name="uninstall.exe" On="install" />
                <RegistryValue Root="HKCU" Key="Software\\edu\\iHBUT Login" Name="NsisCleanup" Type="integer" Value="1" KeyPath="yes" />
            </Component>`;
wxs = replaceOnce(wxs, '<DirectoryRef Id="INSTALLDIR">', '<DirectoryRef Id="INSTALLDIR">' + cleanupComp, '清理组件');
wxs = replaceOnce(
  wxs,
  '<ComponentRef Id="RegistryEntries"/>',
  '<ComponentRef Id="RegistryEntries"/>\n            <ComponentRef Id="CleanupNsis"/>',
  '清理组件引用'
);

// 7. 移除 WebView2 下载 CustomAction
//    模板里的检测条件在实机没命中（机器上明明装了 WebView2 158.x），于是安装时去微软
//    下一个一百多 MB 的安装器，界面卡在 "Installing" 一动不动。Windows 10/11 自带
//    WebView2，这个兜底动作弊大于利，直接去掉。
//
//    只删「这个 CustomAction + 它自己的 InstallExecuteSequence」，不再用
//    “删到第一个 </InstallExecuteSequence>”的宽松正则：模板一旦调整顺序，
//    那种写法会把别的序列项一起吞掉。
const beforeLen = wxs.length;
const webviewAction = /<CustomAction Id='DownloadAndInvokeBootstrapper'[^>]*\/>\s*<InstallExecuteSequence>\s*<Custom Action='DownloadAndInvokeBootstrapper'[\s\S]*?<\/InstallExecuteSequence>/;
if (!webviewAction.test(wxs)) fail('找不到 WebView2 下载动作，模板结构可能已变化');
wxs = wxs.replace(webviewAction, '');
if (wxs.length >= beforeLen || wxs.includes('DownloadAndInvokeBootstrapper')) {
  fail('WebView2 下载动作未被移除');
}

// 8. 安装/升级前先结束正在运行的旧程序，否则 exe 被占用，文件替换会失败
wxs = replaceOnce(
  wxs,
  '<Property Id="REINSTALLMODE" Value="amus" />',
  `<Property Id="REINSTALLMODE" Value="amus" />
        <Property Id="MSIUSEREALADMINDETECTION" Value="1" />

        <!-- 先把运行中的旧版本关掉，避免文件占用导致替换失败 -->
        <Property Id="WixQuietExecCmdLine" Value="&quot;[SystemFolder]taskkill.exe&quot; /F /IM ihbut-login.exe" />
        <CustomAction Id="KillRunningApp" BinaryKey="WixCA" DllEntry="WixQuietExec" Execute="immediate" Return="ignore" />
        <!-- 界面上点安装时先跑的是 UI 序列，它的 InstallValidate 一样会触发
             Restart Manager：旧进程还开着就会被一直等，界面卡在 Validating
             install。静默安装（/qn）不走 UI 序列，所以只在执行序列里加是测不出来的。
             两个序列都要在 InstallValidate 之前把进程杀掉。 -->
        <InstallUISequence>
            <Custom Action="KillRunningApp" Before="CostFinalize" />
        </InstallUISequence>
        <InstallExecuteSequence>
            <Custom Action="KillRunningApp" Before="InstallValidate" />
        </InstallExecuteSequence>`,
  '关闭旧进程动作'
);

// 8.5 卸载时清掉自启项（计划任务 + Run 键），配置/凭据保留。
//     必须排除升级：大版本升级时旧产品会先卸载，不能把用户的开机自启设置删掉。
wxs = replaceOnce(
  wxs,
  `        <InstallExecuteSequence>
            <Custom Action="KillRunningApp" Before="InstallValidate" />
        </InstallExecuteSequence>`,
  `        <InstallExecuteSequence>
            <Custom Action="KillRunningApp" Before="InstallValidate" />
        </InstallExecuteSequence>

        <!-- 卸载时清自启；升级不触发 -->
        <CustomAction Id="CleanupAutostart" FileKey="Path" ExeCommand="--uninstall-cleanup" Execute="deferred" Impersonate="yes" Return="ignore" />
        <InstallExecuteSequence>
            <Custom Action="CleanupAutostart" Before="RemoveFiles">REMOVE="ALL" AND NOT UPGRADINGPRODUCTCODE</Custom>
        </InstallExecuteSequence>`,
  '卸载清理动作'
);

// 9. 加速安装：跳过还原点、逐文件哈希校验、多余的成本计算。
//    这几项都不影响安装结果的正确性——下载时已经校验过整个包的 SHA256，
//    9 MB 的单文件也不值得建系统还原点。
wxs = replaceOnce(
  wxs,
  '<Media Id="1" Cabinet="app.cab" EmbedCab="yes" />',
  `<Media Id="1" Cabinet="app.cab" EmbedCab="yes" />
        <Property Id="MSIFASTINSTALL" Value="7" />`,
  'MSIFASTINSTALL'
);

// 10. 生成物自检：模板或替换一旦漂移，宁可构建失败，也不产出一个少动作的包。
//     尤其是 LaunchApplication：它决定更新装完后程序会不会自动回来。
const requiredMarkers = [
  'InstallScope="perUser"',
  '<Property Id="ALLUSERS" Value="2" />',
  '<Property Id="MSIINSTALLPERUSER" Value="1" />',
  '<Property Id="MSIUSEREALADMINDETECTION" Value="1" />',
  '<Custom Action="LaunchApplication" After="InstallFinalize">AUTOLAUNCHAPP</Custom>',
  '<CustomAction Id="KillRunningApp"',
  '<InstallUISequence>',
  '<CustomAction Id="CleanupAutostart"',
  'REMOVE="ALL" AND NOT UPGRADINGPRODUCTCODE',
  '<Property Id="MSIFASTINSTALL" Value="7" />',
];
for (const marker of requiredMarkers) {
  if (!wxs.includes(marker)) fail(`生成物缺少关键片段：${marker}`);
}

// 不能再有任何"组件只靠文件当 KeyPath"的写法残留（ICE38）
for (const block of wxs.match(/<Component\b[\s\S]*?<\/Component>/g) || []) {
  if (!/<File\b/.test(block)) continue;
  const hasRegKey = /<RegistryValue[^>]*KeyPath="yes"/.test(block);
  if (!hasRegKey) fail('仍有组件用文件作 KeyPath（ICE38 会在 perUser 下失败）');
}

fs.writeFileSync(DST, wxs, 'utf8');
console.log(`✓ 已生成 ${path.relative(ROOT, DST)}（版本 ${version}）`);

// ---- 编译 ----
const wixRoot = path.join(process.env.LOCALAPPDATA || '', 'tauri');
let wixBin = null;
if (fs.existsSync(wixRoot)) {
  const dir = fs.readdirSync(wixRoot).find((d) => d.startsWith('WixTools'));
  if (dir) wixBin = path.join(wixRoot, dir);
}
if (!wixBin) fail('找不到 WiX 工具目录（%LOCALAPPDATA%\\tauri\\WixTools*）');

const obj = path.join(WIXDIR, 'peruser.wixobj');
const outArgIdx = process.argv.indexOf('--out');
const msi = outArgIdx > 0
  ? path.resolve(process.argv[outArgIdx + 1])
  : path.join(ROOT, 'src-tauri', 'target', 'release', 'bundle', 'msi',
      `ihbut-login-${version}-x64-peruser.msi`);

function run(exe, args) {
  const r = spawnSync(path.join(wixBin, exe), args, { cwd: WIXDIR, encoding: 'utf8' });
  const text = `${r.stdout || ''}${r.stderr || ''}`;
  if (r.status !== 0) {
    console.error(text.split('\n').filter((l) => /error/i.test(l)).slice(0, 6).join('\n'));
    fail(`${exe} 编译失败（退出码 ${r.status}）`);
  }
  return text;
}

run('candle.exe', ['-arch', 'x64', DST, '-ext', 'WixUIExtension', '-ext', 'WixUtilExtension', '-out', obj]);
fs.mkdirSync(path.dirname(msi), { recursive: true });
// -sval：跳过 ICE 校验。ICE 需要 Windows Installer 服务，在无服务的构建环境里必然 LGHT0217；
// 结构性问题由 security-check 的断言守着，不靠 ICE。
run('light.exe', [obj, '-ext', 'WixUIExtension', '-ext', 'WixUtilExtension', '-loc', 'locale.wxl', '-sval', '-out', msi]);

// light 会在产物旁生成 .wixpdb（里面是本机绝对路径），部署目录不需要，直接删掉
try { fs.unlinkSync(msi.replace(/\.msi$/i, '.wixpdb')); } catch (_) {}

const size = fs.statSync(msi).size;
console.log(`✓ 产物 ${msi}`);
console.log(`  大小 ${size} 字节（${(size / 1024 / 1024).toFixed(2)} MiB）`);
