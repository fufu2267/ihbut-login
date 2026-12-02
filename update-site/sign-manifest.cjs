// 发布准备工具：只读取已存在的加密私钥，绝不生成或写出私钥。
const fs = require('node:fs');
const crypto = require('node:crypto');

function signManifest(manifest, installer, encryptedPem, passphrase, trustedHex) {
  if (!encryptedPem.includes('-----BEGIN ENCRYPTED PRIVATE KEY-----')) {
    throw new Error('只接受加密 PKCS#8 私钥；请在受保护的发布环境管理密钥');
  }
  if (!passphrase || !/^[a-f\d]{64}$/i.test(trustedHex || '')) {
    throw new Error('需要私钥口令及与客户端构建一致的可信公钥');
  }
  const info = JSON.parse(manifest.toString('utf8'));
  if (!info.version || !/^https:\/\//.test(info.url) ||
      (info.mirrors || []).some(url => url && !/^https:\/\//.test(url))) {
    throw new Error('清单版本或 HTTPS 下载地址无效');
  }
  const digest = crypto.createHash('sha256').update(installer).digest('hex');
  if (digest !== String(info.sha256).toLowerCase()) throw new Error('安装包 SHA256 与清单不一致');
  const key = crypto.createPrivateKey({ key: encryptedPem, passphrase });
  if (key.asymmetricKeyType !== 'ed25519') throw new Error('必须使用 Ed25519 密钥');
  const publicKey = crypto.createPublicKey(key);
  const der = publicKey.export({ type: 'spki', format: 'der' });
  if (der.subarray(-32).toString('hex') !== trustedHex.toLowerCase()) throw new Error('私钥与客户端可信公钥不匹配');
  const signature = crypto.sign(null, manifest, key);
  if (!crypto.verify(null, manifest, publicKey, signature)) throw new Error('签名自检失败');
  return signature.toString('hex') + '\n';
}

if (require.main === module) {
  try {
    const [manifestPath, installerPath, keyPath] = process.argv.slice(2);
    if (!manifestPath || !installerPath || !keyPath) throw new Error('用法：node sign-manifest.cjs version.json 安装包路径 加密私钥路径');
    const signature = signManifest(fs.readFileSync(manifestPath), fs.readFileSync(installerPath),
      fs.readFileSync(keyPath, 'utf8'), process.env.IHBUT_SIGNING_PASSPHRASE,
      process.env.IHBUT_UPDATE_PUBLIC_KEY_HEX);
    // 防止覆盖已经审核或发布过的签名。
    fs.writeFileSync(manifestPath + '.sig', signature, { flag: 'wx' });
    console.log('已生成并验证清单签名；尚未上传任何文件。');
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  } finally {
    delete process.env.IHBUT_SIGNING_PASSPHRASE;
  }
}
module.exports = { signManifest };
