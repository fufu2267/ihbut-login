#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
iHBUT eportal 协议验证脚本
==========================

这是「活文档」：每一个函数对应 eportal 协议的一个步骤，
后续写 Rust 版（eportal.rs）时可以逐段对照翻译。

协议要点（全部来自 2026-11-12 实测）：
  1. 探针         GET  任意 http 站点，不跟随重定向，从 302 Location 取 queryString
  2. 页面配置     POST InterFace.do?method=pageInfo   → RSA 公钥 + 运营商列表
  3. 运营商       GET  InterFace.do?method=getServices
  4. 在线状态     GET  InterFace.do?method=getOnlineUserInfo[?userIndex=]
  5. 登录         POST InterFace.do?method=login
  6. 注销         POST InterFace.do?method=logout

两个必须精确复现的细节：
  * queryString 提交时要「双重 URL 编码」（login_bch.js:678）
  * 密码是「裸 RSA」：无 PKCS#1 填充，明文补零到 126 字节，小端打包，pow(m,e,n)，hex 空格分隔

三条实测铁律（2026-11-12 真机验证，违反会出事）：
  1. 注销会锁死账号约 5 分钟 —— logout 后 1s/3.5s/8s 重登全报「用户不存在或者密码错误」，
     4 分钟后才恢复。所以：断线重连只调 login，绝不调 logout。
  2. login 是幂等的 —— 在线状态下连发多次全部成功，不会互相踢。重连可以放心重试。
  3. 登录后要轮询复核 —— 1 秒内查是 result:"wait"（用户信息不完整），约 2 秒才变 success。

用法：
    python ihbut_eportal.py status              # 查在线状态
    python ihbut_eportal.py services            # 查运营商列表
    python ihbut_eportal.py info                # 查页面配置（含 RSA 公钥）
    python ihbut_eportal.py login               # 登录
    python ihbut_eportal.py logout              # 注销
    python ihbut_eportal.py probe               # 只跑探针，看是否被劫持
    python ihbut_eportal.py test                # 全链路自检
    python ihbut_eportal.py loop 10             # 10 轮 注销→登录 压测

    --user 学号      覆盖配置
    --pwd  密码      覆盖保存的凭据（会在命令行留痕，不推荐）
    --service YD     运营商：DX 电信 / YD 移动 / LT 联通 / default 校园网
    --yes            跳过危险操作确认
"""

from __future__ import annotations

import argparse
import ctypes
import ctypes.wintypes as wt
import getpass
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime

# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------

PORTAL_HOST = "172.16.54.18"
PORTAL_PORT = 80
INTERFACE_PATH = "/eportal/InterFace.do"
INDEX_PATH = "/eportal/index.jsp"

SERVICE_NAMES = {"DX": "电信", "YD": "移动", "LT": "联通", "default": "校园网"}

# 探针：国内环境 gstatic 最稳（来自 v1.52 实测：miui 7.3s 才 302，baidu 超时）
PROBE_URLS = [
    "http://connectivitycheck.gstatic.com/generate_204",
    "http://connect.rom.miui.com/generate_204",
    "http://www.msftconnecttest.com/connecttest.txt",
]

TIMEOUT = 6
# 实测：注销后短时间内重新登录，服务端会返回"用户不存在或者密码错误"（误报）
# 1s / 3.5s / 8s 全部失败，约 4 分钟后才成功 —— 推断是 RADIUS 会话释放需要时间
# 结论：软件不应主动 logout；断线重连只调 login，不调 logout
COOLDOWN_AFTER_LOGOUT = 300.0
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_FILE = os.path.join(BASE_DIR, "config.json")
CRED_FILE = os.path.join(BASE_DIR, ".cred")
QS_FILE = os.path.join(BASE_DIR, ".qs_cache")
LOG_DIR = os.path.join(BASE_DIR, "logs")

DEFAULT_CONFIG = {
    "portalHost": PORTAL_HOST,
    "portalPort": PORTAL_PORT,
    "interfacePath": INTERFACE_PATH,
    "indexPath": INDEX_PATH,
    "user": "",
    "service": "YD",
    "selfService": "https://172.16.54.17:8443/selfservice/",
}


# ---------------------------------------------------------------------------
# 输出
# ---------------------------------------------------------------------------

def log(msg, level="info"):
    symbols = {"info": "  ", "ok": "OK", "err": "!!", "step": "->", "warn": "??"}
    line = "[{}] {} {}".format(datetime.now().strftime("%H:%M:%S"), symbols.get(level, "  "), msg)
    print(line)
    try:
        os.makedirs(LOG_DIR, exist_ok=True)
        with open(os.path.join(LOG_DIR, "eportal.log"), "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        pass


def die(msg, code=1):
    log(msg, "err")
    sys.exit(code)


# ---------------------------------------------------------------------------
# DPAPI（与最终 Rust 版保持一致的凭据存储方式）
# ---------------------------------------------------------------------------

class _DataBlob(ctypes.Structure):
    _fields_ = [("cbData", wt.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


_CRYPT32 = ctypes.windll.crypt32
_KERNEL32 = ctypes.windll.kernel32
_CRYPT32.CryptProtectData.restype = wt.BOOL
_CRYPT32.CryptUnprotectData.restype = wt.BOOL
_UI_FORBIDDEN = 0x1


def _blob(data: bytes) -> _DataBlob:
    buf = ctypes.create_string_buffer(data, len(data))
    return _DataBlob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))


def dpapi_protect(text: str) -> str:
    raw = text.encode("utf-16-le")
    src, dst = _blob(raw), _DataBlob()
    if not _CRYPT32.CryptProtectData(ctypes.byref(src), None, None, None, None,
                                     _UI_FORBIDDEN, ctypes.byref(dst)):
        raise OSError(ctypes.get_last_error(), "CryptProtectData failed")
    out = ctypes.string_at(dst.pbData, dst.cbData)
    _KERNEL32.LocalFree(dst.pbData)
    return out.hex()


def dpapi_unprotect(hexstr: str) -> str:
    raw = bytes.fromhex(hexstr)
    src, dst = _blob(raw), _DataBlob()
    if not _CRYPT32.CryptUnprotectData(ctypes.byref(src), None, None, None, None,
                                       _UI_FORBIDDEN, ctypes.byref(dst)):
        raise OSError(ctypes.get_last_error(), "CryptUnprotectData failed")
    out = ctypes.string_at(dst.pbData, dst.cbData)
    _KERNEL32.LocalFree(dst.pbData)
    return out.decode("utf-16-le")


# ---------------------------------------------------------------------------
# RSA（裸加密，无填充 —— 这是 Dr.COM 的特色，不能用标准库）
# ---------------------------------------------------------------------------

DEFAULT_MAC_HINT = "111111111"


def password_plaintext(password: str, qs: str) -> str:
    """
    组装真正要加密的明文：reverse(密码 + ">" + mac提示)。

    依据认证页自己的代码：
      login_bch.js:767  var passwordMacTemp = password + ">" + macStringTemp;
      AuthInterFace.js:183  passwordEncode = password.split("").reverse().join("");

    macStringTemp 取 URL 的 `mac` 参数，缺失时为 "111111111"。
    **只加密密码会让服务端报"用户不存在或者密码错误"。**
    """
    mac = None
    for pair in qs.split("&"):
        if pair.startswith("mac="):
            mac = pair[4:]
            break
    if not mac:
        mac = DEFAULT_MAC_HINT
    return (password + ">" + mac)[::-1]


def drcom_rsa(plain: str, modulus_hex: str, exponent_hex: str) -> str:
    """
    对应 security.js 的 RSAUtils.encryptedString。

    chunkSize = 2 * (modulus 的 16-bit digit 数 - 1)，1024 bit 时为 126 字节。
    每块按小端字节序解释成大整数，直接 pow(m, e, n)，输出 hex。
    """
    m = int(modulus_hex, 16)
    e = int(exponent_hex, 16)
    chunk = 2 * ((m.bit_length() + 15) // 16 - 1)
    if chunk <= 0:
        raise ValueError("modulus 太短")

    data = [ord(c) for c in plain]
    while len(data) % chunk:
        data.append(0)

    blocks = []
    for i in range(0, len(data), chunk):
        blk = bytes(data[i:i + chunk])
        blocks.append(format(pow(int.from_bytes(blk, "little"), e, m), "x"))
    return " ".join(blocks)


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """禁止跟随重定向 —— 探针必须看到 302 本身才能提取 Location"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirect)


def http_get(url, timeout=TIMEOUT):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with _NO_REDIRECT_OPENER.open(req, timeout=timeout) as r:
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


def http_post_form(url, fields, timeout=TIMEOUT):
    body = "&".join("{}={}".format(k, v) for k, v in fields.items()).encode("utf-8")
    req = urllib.request.Request(url, data=body, method="POST")
    req.add_header("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8")
    req.add_header("User-Agent", UA)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def parse_json(raw: bytes):
    try:
        return json.loads(raw.decode("utf-8", "replace"))
    except (ValueError, UnicodeDecodeError):
        return None


# ---------------------------------------------------------------------------
# 配置与凭据
# ---------------------------------------------------------------------------

def load_config():
    cfg = dict(DEFAULT_CONFIG)
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, encoding="utf-8") as f:
                cfg.update(json.load(f))
        except (OSError, ValueError) as e:
            log("配置文件读取失败，使用默认值：{}".format(e), "warn")
    return cfg


def save_config(cfg):
    with open(CONFIG_FILE, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
        f.write("\n")


def load_credential():
    if not os.path.exists(CRED_FILE):
        return None
    try:
        with open(CRED_FILE, encoding="utf-8") as f:
            return dpapi_unprotect(json.load(f)["password"])
    except (OSError, ValueError, KeyError) as e:
        log("凭据读取失败：{}".format(e), "warn")
        return None


def save_credential(password):
    payload = {"password": dpapi_protect(password)}
    with open(CRED_FILE, "w", encoding="utf-8") as f:
        json.dump(payload, f)
    log("密码已用 DPAPI 加密保存到 {}".format(os.path.basename(CRED_FILE)), "ok")


def load_qs_cache():
    if not os.path.exists(QS_FILE):
        return None
    try:
        with open(QS_FILE, encoding="utf-8") as f:
            return json.load(f).get("queryString")
    except (OSError, ValueError):
        return None


def save_qs_cache(qs, source):
    with open(QS_FILE, "w", encoding="utf-8") as f:
        json.dump({"queryString": qs, "source": source,
                   "time": datetime.now().isoformat(timespec="seconds")},
                  f, ensure_ascii=False, indent=2)


# ---------------------------------------------------------------------------
# 协议步骤
# ---------------------------------------------------------------------------

def probe():
    """
    探针：判断当前是否被劫持到认证页。

    返回 (online: bool, location: str|None)
      online=True  → 能正常上网（204）
      online=False → 被 302 到 eportal，location 是完整跳转地址
    """
    for url in PROBE_URLS:
        try:
            code, headers, body = http_get(url)
        except Exception as e:
            log("探针失败 {}：{}".format(url, e), "warn")
            continue

        location = None
        for k, v in headers.items():
            if k.lower() == "location":
                location = v
                break

        if code in (301, 302, 303, 307, 308) and location:
            log("{} → {} {}".format(url.split("/")[2], code, location[:90]), "step")
            if "/eportal/" in location or "srun_portal" in location:
                return False, location
            return True, location

        if code == 204:
            return True, None
        if code == 200 and "connecttest" in url and b"Microsoft Connect Test" in body:
            return True, None

    log("所有探针都失败，网络可能不可达", "warn")
    return None, None


def query_string_from_location(location: str):
    """从 302 Location 里取出 ? 之后的整段（保持原样，不再解码）"""
    if not location or "?" not in location:
        return None
    qs = location.split("?", 1)[1]
    return qs or None


def double_encode(qs: str) -> str:
    """login_bch.js:678 —— encodeURIComponent(encodeURIComponent(qs))"""
    return urllib.parse.quote(urllib.parse.quote(qs, safe=""), safe="")


def _portal_base(cfg):
    return "http://{}:{}{}".format(cfg["portalHost"], cfg["portalPort"], cfg["interfacePath"])


def page_info(cfg, qs):
    """POST method=pageInfo —— 拿 RSA 公钥、运营商、公告"""
    url = _portal_base(cfg) + "?method=pageInfo"
    _, raw = http_post_form(url, {"queryString": double_encode(qs)})
    data = parse_json(raw)
    if not data:
        raise RuntimeError("pageInfo 返回非 JSON：{}".format(raw[:200]))
    return data


def get_services(cfg, qs=None):
    """GET method=getServices —— 运营商列表（不带 queryString 也能返回）"""
    url = _portal_base(cfg) + "?method=getServices"
    if qs:
        url += "&queryString=" + double_encode(qs)
    _, _, raw = http_get(url)
    return parse_json(raw) or {}


def get_online_info(cfg, user_index=None):
    """GET method=getOnlineUserInfo —— 在线状态，纯只读，不影响上网"""
    url = _portal_base(cfg) + "?method=getOnlineUserInfo"
    if user_index:
        _, raw = http_post_form(url, {"userIndex": user_index})
    else:
        _, _, raw = http_get(url)
    return parse_json(raw) or {}


def login(cfg, username, password, service, qs):
    """
    完整登录：pageInfo 取公钥 → RSA 加密 → POST login
    返回 (ok, message, user_index)
    """
    info = page_info(cfg, qs)

    encrypt = str(info.get("passwordEncrypt", "false")).lower() == "true"
    if encrypt:
        modulus = info.get("publicKeyModulus") or ""
        exponent = info.get("publicKeyExponent") or "10001"
        if not modulus:
            raise RuntimeError("服务端要求加密但未返回公钥")
        plain = password_plaintext(password, qs)
        payload_pwd = drcom_rsa(plain, modulus, exponent)
        log("明文 {} 字符（reverse(密码>MAC提示)）→ 密文 {} 字符，RSA {} bit".format(
            len(plain), len(payload_pwd), int(modulus, 16).bit_length()), "step")
    else:
        payload_pwd = password
        log("服务端未启用密码加密，明文提交", "warn")

    fields = {
        "userId": username,
        "password": urllib.parse.quote(payload_pwd, safe=""),
        "service": service,
        "queryString": double_encode(qs),
        "operatorPwd": "",
        "operatorUserId": "",
        "validcode": "",
        "passwordEncrypt": "true" if encrypt else "false",
    }

    url = _portal_base(cfg) + "?method=login"
    _, raw = http_post_form(url, fields)
    data = parse_json(raw)
    if not data:
        return False, "登录返回非 JSON：{}".format(raw[:200]), None

    result = data.get("result")
    message = data.get("message") or ""
    user_index = data.get("userIndex")

    if result == "success":
        return True, message or "请求已受理", user_index
    return False, message or "未知错误", user_index


def logout(cfg, user_index):
    """POST method=logout —— 注销当前会话"""
    url = _portal_base(cfg) + "?method=logout"
    _, raw = http_post_form(url, {"userIndex": user_index})
    data = parse_json(raw) or {}
    ok = data.get("result") == "success"
    return ok, data.get("message") or "", data


# ---------------------------------------------------------------------------
# 业务编排
# ---------------------------------------------------------------------------

def cmd_probe(cfg, args):
    online, location = probe()
    if online is None:
        die("所有探针失败，检查是否连着 iHBUT WiFi")
    if online:
        log("当前在线（探针返回正常）", "ok")
        return
    log("检测到认证页劫持", "warn")
    qs = query_string_from_location(location)
    if qs:
        save_qs_cache(qs, "probe")
        log("queryString 已缓存：{}".format(qs[:80]), "ok")


def cmd_status(cfg, args):
    info = get_online_info(cfg)
    result = info.get("result")
    if result == "success":
        log("在线", "ok")
        print("    账号   {}".format(info.get("userId")))
        print("    姓名   {}".format(info.get("userName")))
        print("    IP     {}".format(info.get("userIp")))
        print("    MAC    {}".format(info.get("userMac")))
        print("    运营商 {} ({})".format(info.get("service"), info.get("realServiceName")))
        print("    套餐   {}".format(info.get("userPackage")))
        print("    分组   {}".format(info.get("userGroup")))
        print("    到期   {}".format(info.get("maxLeavingTime")))
        print("    心跳   {}".format(info.get("keepaliveInterval")))
    elif result == "wait":
        log("会话未完成：{}".format(info.get("message")), "warn")
    else:
        log("不在线：{}".format(info.get("message") or result), "warn")


def cmd_services(cfg, args):
    qs = load_qs_cache()
    data = get_services(cfg, qs)
    print(json.dumps(data, ensure_ascii=False, indent=2)[:1200])


def cmd_info(cfg, args):
    qs = load_qs_cache()
    if not qs:
        die("没有缓存的 queryString，先运行 probe（需要处于未认证状态）")
    info = page_info(cfg, qs)
    print("    加密      {}".format(info.get("passwordEncrypt")))
    print("    指数      {}".format(info.get("publicKeyExponent")))
    mod = info.get("publicKeyModulus") or ""
    print("    模数      {}… ({} hex)".format(mod[:32], len(mod)))
    print("    验证码    {}".format(info.get("validCodeUrl") or "无"))
    print("    公告      {}".format((info.get("announcement") or "")[:80]))
    svc = info.get("service") or {}
    for k, v in svc.items():
        print("    运营商    {} = {} (默认={})".format(k, v.get("serviceShowName"), v.get("serviceDefault")))


def resolve_query_string(cfg, allow_online=False):
    """优先用探针实时拿到的，其次用缓存"""
    online, location = probe()
    if online is False:
        qs = query_string_from_location(location)
        if qs:
            save_qs_cache(qs, "probe")
            return qs
    if online is True and not allow_online:
        cached = load_qs_cache()
        if cached:
            log("当前已在线，使用缓存的 queryString", "warn")
            return cached
        die("当前已在线，无法获取 queryString。请先注销，或在浏览器里打开一次认证页")
    cached = load_qs_cache()
    if cached:
        log("使用缓存的 queryString", "warn")
        return cached
    die("拿不到 queryString")


def verify_online(cfg, username, user_index, attempts=5, interval=1.0):
    """
    登录后复核。

    实测：eportal 处理登录有 1~3 秒延迟，立刻查会拿到 result="wait"
    （"用户信息不完整，请稍后重试"），但实际已经登录成功。
    所以必须轮询，不能查一次就下结论。
    """
    check = {}
    for i in range(attempts):
        time.sleep(interval)
        check = get_online_info(cfg, user_index)
        result = check.get("result")
        if result == "success" and check.get("userId") == username:
            if i > 0:
                log("复核第 {} 次通过（延迟约 {:.1f}s）".format(i + 1, (i + 1) * interval), "step")
            return True, check
        if result == "fail":
            break
    return False, check


def cmd_login(cfg, args):
    username = args.user or cfg.get("user") or ""
    if not username:
        username = input("学号：").strip()
        cfg["user"] = username
        save_config(cfg)

    password = args.pwd or load_credential()
    if not password:
        password = getpass.getpass("密码：")
        save_credential(password)

    service = (args.service or cfg.get("service") or "YD").strip()
    if service not in SERVICE_NAMES:
        die("service 只能是 {} 之一".format("/".join(SERVICE_NAMES)))

    log("账号 {}  运营商 {} ({})".format(username, service, SERVICE_NAMES[service]), "step")
    qs = resolve_query_string(cfg, allow_online=True)
    ok, message, user_index = login(cfg, username, password, service, qs)

    if not ok:
        log("登录失败：{}".format(message), "err")
        return False

    log("登录请求已受理，复核在线状态…", "step")
    ok, check = verify_online(cfg, username, user_index)
    if ok:
        log("登录成功：{} {} {}".format(
            check.get("userName"), check.get("userIp"), check.get("userPackage")), "ok")
        return True

    log("登录未完成（{}）。可能密码错误或运营商选错".format(check.get("message")), "err")
    return False


def cmd_logout(cfg, args):
    if not args.yes:
        ans = input("注销会断开网络，确认？[y/N] ").strip().lower()
        if ans != "y":
            log("已取消")
            return False

    info = get_online_info(cfg)
    user_index = info.get("userIndex")
    if not user_index:
        log("当前不在线", "warn")
        return True

    ok, message, data = logout(cfg, user_index)
    if ok:
        log("注销成功", "ok")
    else:
        log("注销失败：{}".format(message or data), "err")
    return ok


def cmd_test(cfg, args):
    log("=== 1. 探针 ===", "step")
    online, location = probe()
    if online is None:
        die("网络不可达")
    print("    在线 = {}".format(online))

    qs = query_string_from_location(location) or load_qs_cache()
    if not qs:
        die("拿不到 queryString，无法继续")
    print("    queryString = {}…".format(qs[:60]))

    log("=== 2. pageInfo ===", "step")
    info = page_info(cfg, qs)
    print("    passwordEncrypt = {}".format(info.get("passwordEncrypt")))
    print("    modulus 长度     = {}".format(len(info.get("publicKeyModulus") or "")))
    print("    运营商数量       = {}".format(len(info.get("service") or {})))

    log("=== 3. RSA 自检 ===", "step")
    mod = info.get("publicKeyModulus")
    exp = info.get("publicKeyExponent")
    if mod:
        cipher = drcom_rsa("test123", mod, exp)
        print("    密文长度 = {} chars（1024bit 单块应为 256）".format(len(cipher)))
        print("    块数     = {}".format(len(cipher.split(" "))))

    log("=== 4. 在线状态 ===", "step")
    cur = get_online_info(cfg)
    print("    result = {} / {}".format(cur.get("result"), cur.get("message")))
    if cur.get("result") == "success":
        print("    账号   = {}".format(cur.get("userId")))

    log("=== 自检完成 ===", "ok")


def cmd_loop(cfg, args):
    rounds = args.rounds
    if not args.yes:
        ans = input("将连续 {} 轮 注销→登录，期间会反复断网。确认？[y/N] ".format(rounds)).strip().lower()
        if ans != "y":
            log("已取消")
            return

    username = args.user or cfg.get("user")
    password = args.pwd or load_credential()
    service = args.service or cfg.get("service") or "YD"
    if not username or not password:
        die("需要账号和已保存的密码（先跑一次 login）")

    ok_count = 0
    last_error = ""
    for i in range(1, rounds + 1):
        log("--- 第 {}/{} 轮 ---".format(i, rounds), "step")

        if args.logout_each:
            info = get_online_info(cfg)
            if info.get("userIndex"):
                logout(cfg, info["userIndex"])
                log("等待 {}s 让服务端释放会话…".format(int(COOLDOWN_AFTER_LOGOUT)), "warn")
                time.sleep(COOLDOWN_AFTER_LOGOUT)

        qs = resolve_query_string(cfg, allow_online=True)
        ok, message, ui = login(cfg, username, password, service, qs)
        if ok:
            passed, _ = verify_online(cfg, username, ui, attempts=4, interval=0.8)
            if passed:
                ok_count += 1
                log("第 {} 轮通过".format(i), "ok")
                continue
        last_error = message
        log("第 {} 轮失败：{}".format(i, message), "err")

    log("压测完成：{}/{} 通过".format(ok_count, rounds),
        "ok" if ok_count == rounds else "err")

    if ok_count != rounds:
        log("最后一轮未成功，补登一次保证有网…", "warn")
        if last_error and "密码" in last_error and not args.logout_each:
            log("提示：若刚执行过注销，需等待约 5 分钟服务端才会释放会话，"
                "期间登录一律报\"用户不存在或者密码错误\"", "warn")
        qs = resolve_query_string(cfg, allow_online=True)
        ok, message, ui = login(cfg, username, password, service, qs)
        if ok:
            passed, _ = verify_online(cfg, username, ui, attempts=8, interval=1.2)
            log("已恢复在线" if passed else "恢复失败：{}".format(message),
                "ok" if passed else "err")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="iHBUT eportal 协议验证脚本",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=[
        "status", "services", "info", "login", "logout", "probe", "test", "loop"],
        help="要执行的命令")
    parser.add_argument("rounds", nargs="?", type=int, default=10,
                        help="loop 的轮数，默认 10")
    parser.add_argument("--user", help="学号")
    parser.add_argument("--pwd", help="密码（不推荐，会留在命令历史）")
    parser.add_argument("--service", help="DX 电信 / YD 移动 / LT 联通 / default 校园网")
    parser.add_argument("--yes", action="store_true", help="跳过危险操作确认")
    parser.add_argument("--logout-each", action="store_true",
                        help="每轮先注销再登录（会长时间断网，注销后需等 5 分钟）")
    args = parser.parse_args()

    cfg = load_config()
    if not args.user and cfg.get("user"):
        args.user = cfg["user"]

    handler = {
        "probe": cmd_probe,
        "status": cmd_status,
        "services": cmd_services,
        "info": cmd_info,
        "login": cmd_login,
        "logout": cmd_logout,
        "test": cmd_test,
        "loop": cmd_loop,
    }[args.command]

    try:
        handler(cfg, args)
    except KeyboardInterrupt:
        log("用户中断")
        sys.exit(130)
    except Exception as e:
        die("{}: {}".format(type(e).__name__, e))


if __name__ == "__main__":
    main()
