# eportal 协议验证脚本

湖工大校园网（`172.16.54.18`，城市热点 Dr.COM ePortal）的命令行验证工具。
既是测试工具，也是后续 Rust 版（`eportal.rs`）的参照实现——每个函数对应协议的一步。

## 快速开始

```bash
cd iHBUT-Login/proto

# 1. 看当前状态（只读，不断网）
python ihbut_eportal.py status

# 2. 全链路自检（只读，不断网）
python ihbut_eportal.py test

# 3. 登录（会提示输入密码，首次保存后自动复用）
python ihbut_eportal.py login
```

首次运行会自动生成 `config.json`，需要填学号。密码第一次输入后会用
**Windows DPAPI** 加密存到 `.cred`，之后不需要再输。

## 命令

| 命令 | 作用 | 会不会断网 |
|---|---|---|
| `status` | 查在线状态：账号、IP、套餐、到期时间 | 不会 |
| `services` | 查运营商列表（DX/YD/LT/default） | 不会 |
| `info` | 查页面配置：RSA 公钥、公告、验证码开关 | 不会 |
| `probe` | 只跑探针，看是否被劫持到认证页 | 不会 |
| `test` | 全链路自检（探针 + 公钥 + RSA + 状态） | 不会 |
| `login` | 登录 | 不会 |
| `logout` | 注销 | **会，且约 5 分钟无法重登** |
| `loop N` | 连续登录 N 次，验证幂等性 | 不会 |

参数：

```bash
--user 学号          # 覆盖 config.json
--pwd 密码           # 不推荐，会留在命令历史
--service YD         # DX 电信 / YD 移动 / LT 联通 / default 校园网
--yes                # 跳过危险操作确认
--logout-each        # loop 时每轮先注销（需等 5 分钟，慎用）
```

## 三条实测铁律

> 以下全部来自 2026-11-12 真机验证，不是推测。

### 1. 注销会锁死账号约 5 分钟

| 操作 | 结果 |
|---|---|
| logout → 1 秒后 login | ❌ 「用户不存在或者密码错误!」 |
| logout → 3.5 秒后 login | ❌ 同上 |
| logout → 8 秒后 login | ❌ 同上 |
| logout → 4 分钟后 login | ✅ 成功 |

返回的「密码错误」是**误报**，实际是 RADIUS 会话还没释放。

**所以：断线重连只调 `login`，永远不要调 `logout`。**

### 2. login 是幂等的

在线状态下连续登录 3 次，全部成功，会话不会互相踢。
重连逻辑可以放心重试（但密码错误时不要超过 1 次）。

### 3. 登录后必须轮询复核

`login` 返回 `result:"success"` 只代表请求受理了。要判断是否真的在线：

```
1 秒内查 getOnlineUserInfo → result:"wait"（用户信息不完整，其实已登录）
约 2 秒后             → result:"success"
```

所以复核要重试 4~5 次、每次间隔 1 秒。

## 文件

| 文件 | 说明 |
|---|---|
| `ihbut_eportal.py` | 主脚本 |
| `config.json` | 学号、运营商、门户地址 |
| `.cred` | DPAPI 加密的密码（换电脑/换用户解不开） |
| `.qs_cache` | 上次抓到的 queryString（每次接入都会变） |
| `logs/eportal.log` | 运行日志 |

## 协议速查

```
探针    GET  http://connectivitycheck.gstatic.com/generate_204
             → 302，Location 含 /eportal/ 即离线，从 ? 后取 queryString

公钥    POST InterFace.do?method=pageInfo
             body: queryString=<双重编码>
             → publicKeyModulus(1024bit) / publicKeyExponent(10001) / passwordEncrypt

登录    POST InterFace.do?method=login
             body: userId & password(RSA) & service & queryString & passwordEncrypt=true
             → {result, userIndex, message}

状态    GET  InterFace.do?method=getOnlineUserInfo[?userIndex=]

注销    POST InterFace.do?method=logout   ← 别调，会锁 5 分钟
```

RSA 是**裸加密**，不是标准 PKCS#1：

```python
chunk = 2 * ((modulus.bit_length() + 15) // 16 - 1)   # 1024bit → 126 字节
int.from_bytes(block, "little")                        # 小端打包
pow(m, e, n)                                           # 直接模幂
format(c, "x")                                         # hex，多块空格分隔
```

## 下一步

- [ ] 用这个脚本在**断网状态**跑一次 `login`，确认探针能拿到真实 queryString
- [ ] 把 `eportal.rs` 按这份脚本翻译成 Rust
- [ ] Rust 版加上 mock 测试（fixtures 回放），摆脱对校园网的依赖
