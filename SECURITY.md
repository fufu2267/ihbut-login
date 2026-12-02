# 安全策略

## 支持范围

只对[最新发布版本](https://github.com/fufu2267/ihbut-login/releases/latest)提供安全修复。旧版本请先升级再报告。

## 报告漏洞

**请不要开公开 Issue。** 通过 GitHub 的私密漏洞报告提交：

https://github.com/fufu2267/ihbut-login/security/advisories/new

报告时请说明：影响版本、复现步骤、可能的后果。如果涉及凭据处理或更新链，请特别标注。

## 这个程序处理哪些敏感数据

了解这些有助于判断问题严重性：

| 数据 | 存放位置 | 保护方式 |
|---|---|---|
| 学号 | `%APPDATA%\iHBUT-Login\config.json` | 明文（学号本身不是秘密） |
| 密码 | `%LOCALAPPDATA%\iHBUT-Login\.cred` | Windows DPAPI，以当前用户为作用域加密 |
| 运行日志 | `%LOCALAPPDATA%\iHBUT-Login\app.log` | 明文，含学号、内网 IP、网卡 MAC |

- 密码**不会**回传前端：界面只在内存里持有本次输入的内容，已保存的凭据由后端直接使用。
- 程序不联网上传任何数据。唯一的对外请求是门户认证和更新源检查。
- DPAPI 加密的作用域是当前 Windows 用户，换用户或换机器都解不开。这也意味着**拿到你 Windows 账户控制权的人可以解密**，这不是程序能防住的边界。

## 不属于安全问题的

- 杀毒软件报毒：安装包未做代码签名，启发式引擎会误判。成因分析见 [docs/误报申诉材料.md](docs/误报申诉材料.md)。
- Windows SmartScreen 提示「未知发布者」：同上，需要付费代码签名证书才能消除。
- 学校网络中心封禁：程序未做任何对抗检测的处理，被封属于使用后果，不是漏洞。
