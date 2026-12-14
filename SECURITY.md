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

- **已保存的密码会回填到界面**：`get_saved_password` 会把 DPAPI 解出的明文交给 WebView，写进密码框，前端 `fillSavedPassword` 直接使用。也就是说，明文会短暂存在于渲染进程内存与 DOM 的 `input.value` 里。这是用户明确要求的交互（打开就能点登录），代价是 WebView 侧的 XSS 或内存转储可以拿到它；DPAPI 只保护磁盘上的 `.cred`。
- 程序发起的对外请求只有三类：门户认证（HTTP，内网）、更新清单与安装包（HTTPS）、匿名使用统计（HTTPS，5 个字段，见 README）。除此之外没有别的出站连接，也不常驻监听。
- DPAPI 加密的作用域是当前 Windows 用户，换用户或换机器都解不开。这也意味着**拿到你 Windows 账户控制权的人可以解密**，这不是程序能防住的边界。

## 不属于安全问题的

- 杀毒软件报毒：安装包未做代码签名，启发式引擎会误判。本项目用 perUser MSI 降低触发面，VT 检出为 1/61（仅卡巴启发式）。
- Windows SmartScreen 提示「未知发布者」：同上，需要付费代码签名证书才能消除。
- 学校网络中心封禁：程序未做任何对抗检测的处理，被封属于使用后果，不是漏洞。
