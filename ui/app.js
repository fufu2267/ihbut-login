
const { invoke } = window.__TAURI__.core;
const $ = (id) => document.getElementById(id);

const el = {
  badge: $("badge"), badgeText: $("badgeText"), ver: $("ver"),
  statusText: $("statusText"), pulse: $("pulse"), msg: $("msg"),
  user: $("user"), pwd: $("pwd"), eye: $("btn-eye"),
  op: $("op"), auto: $("auto"), autoSwitch: $("autoSwitch"),
  login: $("btn-login"), logout: $("btn-logout"),
  portal: $("btn-portal"),
  portalGuide: $("btn-portal-guide"),
  guideCard: $("guideCard"), statusCard: $("statusCard"),
  btnUpdate: $("btnUpdate"), updateVer: $("updateVer"),
  updMask: $("updMask"), updVer: $("updVer"), updNotes: $("updNotes"),
  updBar: $("updBar"), updFill: $("updFill"), updStat: $("updStat"),
  updGo: $("updGo"), updLater: $("updLater"), updX: $("updX"),
  updManual: $("updManual"),
  gs1: $("gs1"), gs1Hint: $("gs1Hint"), gs2: $("gs2"), gs3: $("gs3"),
  copy: $("btn-copy"), copyLimit: $("copyLimit"), more: $("btn-more"),
  folder: $("btn-folder"), clear: $("btn-clear"),
  logs: $("logs"), logpath: $("logpath"),
  logMode: $("logMode"),
};

let busy = false;
let userEdited = false;
let opEdited = false;
let pwdEdited = false;
// 自动回填只属于保存的账号，切换学号时清空。
let pwdAutoUser = "";
let formRevision = 0;
let stateRevision = 0;
// 状态请求的先后顺序：迟到的旧响应整体丢弃，不能拿它覆盖刚登录/注销后的界面。
let stateSeq = 0;
let appliedSeq = 0;
let actualAutoStart = false;
let settingsPending = null;
let settingsTask = null;
let logoutArm = false;
let logoutTimer = null;
let logText = "";
// 最后一次渲染的状态：节流倒计时结束后用它恢复「当前在线」这类正常文案
let lastState = null;
// 本次窗口是否由更新提示拉起（后端 --update）：决定关掉弹层后要不要退出窗口
let openedForUpdate = false;
// 日志首屏只渲染 500 行；「加载更早」每次多要 500 行，最多 2000 行。
// 更早的记录一直在 app.log 里，没有被删除，只是不一次塞进 DOM。
/// 复制条数预设：0 表示「全部已加载」
const COPY_PRESETS = [100, 200, 500, 0];
const COPY_DEFAULT = 200;
const COPY_KEY = "ihbut.copyLimit";
let copyLimit = COPY_DEFAULT;
const LOG_PAGE = 500;
const LOG_MAX = 2000;
let logLimit = LOG_PAGE;
// 日志详细程度：false = 简洁（默认，只留重要信息），true = 丰富（完整原始日志）。
// 选择记在本地，下次打开保持；日志本身不受影响，「复制」始终给完整内容。
const LOG_MODE_KEY = "ihbut.logMode";
let richLog = false;
try {
  // 存储值沿用 "rich" / "simple"，兼容旧版本已记住的选择
  richLog = localStorage.getItem(LOG_MODE_KEY) === "rich";
} catch (_) { /* 禁用本地存储时保持默认 */ }
let lastLogLines = [];

// 门户回 wait 时的有限次复查：最多 3 轮，间隔递增，拿到明确结果就停。
// 不能无限重试：门户真出问题时，一直打接口既没用又浪费。
let pendingTimer = null;
let pendingTries = 0;
const PENDING_DELAYS = [1500, 3000, 5000];

function errText(e) {
  return typeof e === "string" ? e : (e && e.message) || String(e);
}

// 每条提示的序号：任何一次写提示都会 +1，用来判断"到点时这条还在不在"。
let msgSeq = 0;

function setMsg(text, kind) {
  msgSeq++;
  el.msg.textContent = text || "";
  el.msg.className = "status-desc" + (kind ? " " + kind : "");
}

// 一次性提示（登录成功、已是最新版本）至少停留这么久，期间心跳不覆盖。
// 以前这类消息会被"切回窗口"触发的刷新立刻顶掉，一闪就没了。
let msgHoldUntil = 0;
const MSG_HOLD_MS = 4000;

function setMsgHold(text, kind, ms = MSG_HOLD_MS) {
  setMsg(text, kind);
  msgHoldUntil = Date.now() + ms;
  // 到点主动收回，不必等 30 秒心跳：否则这条会一直挂在屏幕上，
  // 看起来像"一直在检查更新"。
  const mine = msgSeq;
  setTimeout(() => {
    if (mine !== msgSeq) return; // 期间已有新提示（操作中、节流倒计时等）
    if (throttleTimer || busy) return;
    msgHoldUntil = 0;
    const s = lastState;
    // 在线时统一回到「当前在线」，不要退回上一次的一次性文案（如「登录成功」）；
    // 离线时保留后端的说明（如「已注销…」「查询失败…」），那些是有用信息。
    const back = s && s.online ? "当前在线" : (s && s.lastMessage) || "";
    setMsg(back, s && s.online ? "ok" : "");
  }, ms);
}

// ---------- 登录节流的倒计时 ----------
// 后端把剩余秒数放在错误串前缀里（`THROTTLE 3<TAB>文案`），这里剥掉再显示。
// 以前提示里的数字是死的，4 秒过后还挂在界面上，看起来像卡住了。
let throttleTimer = null;

function clearThrottle() {
  if (throttleTimer) {
    clearInterval(throttleTimer);
    throttleTimer = null;
  }
}

function parseThrottle(text) {
  const m = /^THROTTLE (\d+)\t([\s\S]*)$/.exec(text);
  return m ? { left: Number(m[1]), text: m[2] } : null;
}

function startThrottle(left, text) {
  clearThrottle();
  let n = left;
  const paint = () => {
    if (n <= 0) {
      clearThrottle();
      // 倒计时结束就换回正常状态，而不是把一句"请等"永远留在下面
      const back = lastState && lastState.online ? "当前在线" : "";
      setMsg(back, back ? "ok" : "");
      return;
    }
    setMsg(n === left ? text : "请等 " + n + " 秒再试", "warn");
    n -= 1;
  };
  paint();
  throttleTimer = setInterval(paint, 1000);
}

// ---------- 日志渲染：把 [时间] [阶段] 正文 拆成三列 ----------
const LINE_RE = /^\[(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2})(?:\.(\d{3}))?\]\s*(?:\[([A-Za-z!]+)\s*\])?\s*([\s\S]*)$/;

// ---------- 日志阶段规则：配色、简洁视图筛选、正文压缩集中在一处 ----------
//
// cls    —— 标签配色（未知阶段回落 s-probe）
// keep   —— 简洁视图是否保留；缺省保留
// format —— 简洁视图的正文压缩，只在渲染时执行
//
// 只影响展示：读到的原始行、复制内容、日志文件都不变。规则按阶段标签给默认值，
// 再让错误关键词一票通过，避免把「失败 / 超时」这类关键行误藏。
// 新增阶段只改这张表，不需要再去改渲染函数。
const LOG_ERROR_RE = /失败|错误|异常|超时|无法|不可达|未完成|风险|警告|拒绝|无效|panic|PANIC|os error|退出码/;

// 看着像错误、其实是正常流程的固定文案：必须先于「错误关键词」判断
const LOG_NOISE_RE =
  /认证页不可达，开始巡查无线网络|result=fail message=获取用户信息失败，用户可能已经下线|^上报未完成|^\d{1,3}(\.\d{1,3}){3} <- /;

const LOG_STAGES = {
  // 启动：只留开机/巡查拉起的那一次，重复打开界面的「GUI 模式启动」不值一提
  START: {
    cls: "s-start",
    keep: (t) => /自动登录模式/.test(t),
    format: (t) => t.replace(/，参数=\[[\s\S]*$/, ""),
  },
  // 配置、协议细节、RSA、页面 JSON：调试信息，且含学号/IP/Cookie
  CONFIG: { cls: "s-config", keep: () => false },
  SESSION: { cls: "s-session", keep: () => false },
  PAGEINFO: { cls: "s-pageinfo", keep: () => false },
  RSA: { cls: "s-rsa", keep: () => false },
  // 探针：只留一行结论（分段汇总 / 网络未就绪 / 门户不可达）。
  // 逐路明细（`1.1.1.1 <- 连接失败…`）一次探测就要占两三行，且内容只差 IP，
  // 已进噪声清单，「丰富」视图里仍可看。
  PROBE: {
    cls: "s-probe",
    keep: (t) => /探针 #|第 \d+ 次探测|网络尚未就绪|不可达/.test(t),
    // 分段汇总本身就有三百多字（每路一条线程/请求/收到），只留结论和两个时刻
    format: (t) => {
      const m = /^探针 #(\d+) 分段：[\s\S]*?首果 (\d+)ms \/ 结束 (\d+)ms，结论 ([^；]+)/.exec(t);
      if (!m) return t;
      const [, seq, first, last, verdict] = m;
      const tail = Number(last) - Number(first);
      // 结论早就出来了，只是还有一路在拖：把这两件事分开说，别让人以为等了 3 秒
      return tail >= 1000
        ? `探针 #${seq}：${verdict}（${first}ms 得出，另有一路拖到 ${(Number(last) / 1000).toFixed(1)}s）`
        : `探针 #${seq}：${verdict}（${first}ms）`;
    },
  },
  // 登录：轮次开始 + 服务端响应；「准备提交 / 请求已受理」与响应重复
  LOGIN: {
    cls: "s-login",
    keep: (t) => /^=== 第|响应 result=|失败/.test(t),
    format: (t) =>
      t.replace(/（客户端构造[\s\S]*$/, "").replace(
        /^响应 result=success 有 userIndex=true message=（提交 (\d+)ms）$/,
        "登录请求已受理（提交 $1ms）"
      ),
  },
  LOGOUT: {
    cls: "s-login",
    keep: (t) => /响应/.test(t),
    format: (t) =>
      t.replace(/^响应 result=(success|fail) message=(.*)$/, (m, r, msg) =>
        r === "success" ? "已注销" : "注销失败：" + msg
      ),
  },
  // 复核 / 状态：fail、界面复查都留；成功的日常状态与 DONE 重复，
  // 每次开界面必现的 wait 也不是异常（复检结束会给出结论）。
  // 「用户可能已经下线」是登录前的正常状态，不是错误，简洁视图不展示。
  VERIFY: {
    cls: "s-verify",
    // 「门户尚未就绪」是每次登录都会有的中间态，结论行才是结论
    keep: (t) => !/result=wait/.test(t),
    format: (t) =>
      t
        .replace(
          /^第 \d+\/\d+ 次 result=wait message=用户信息不完整，请稍后重试（复核 (\d+)ms）$/,
          "复核：门户尚未就绪（$1ms）"
        )
        .replace(
          /^第 \d+\/\d+ 次 result=success message=获取用户信息成功（复核 (\d+)ms）$/,
          "复核：确认在线（$1ms）"
        ),
  },
  STATUS: {
    cls: "s-probe",
    keep: (t) =>
      !/用户可能已经下线|开始确认在线状态/.test(t) && /result=fail|界面复查：结束/.test(t),
    format: (t) =>
      t.replace(/^界面复查：结束 online=\S+ pending=\S+ 文案=(.*)$/, "界面复查：$1"),
  },
  // 完成信息：登录结果、在线状态、总耗时；自动登录终止属于失败汇总，不能藏
  DONE: {
    cls: "s-done",
    keep: (t) => /登录成功|已在线|结果：|本轮总耗时|自动登录终止/.test(t),
    // 汇总行是等宽对齐写的，日志里那一串空格只会把行拉长
    format: (t) => t.replace(/ {2,}/g, " ").trim(),
  },
  // 无线：只留最终结果和故障；扫描轮次 / 配置检查属于诊断
  WIFI: {
    cls: "s-verify",
    keep: (t) => /地址可用|失败|不可达|超时|未找到|不在附近|没有配置|拒绝/.test(t),
  },
  AUTOSTART: { cls: "s-config", keep: (t) => /失败|错误|已修正/.test(t) },
  GUI: { cls: "s-probe", keep: (t) => !/读取应用状态/.test(t) },
  NOTIFY: { cls: "s-done", keep: () => false },
  UPDATE: {
    cls: "s-probe",
    format: (t) => {
      let out = t
        .replace(/^开始下载 (.+?)：https?:\/\/\S+$/, "开始下载 v$1")
        .replace(/^安装包已下载并校验通过：.*$/, "安装包已下载并校验通过");
      if (/^启动 msiexec：/.test(out)) out = "启动安装程序（msiexec 静默安装）";
      if (/^启动 NSIS 安装包：/.test(out)) out = "启动安装程序（NSIS 静默安装）";
      // 失败串压成一句人话：原文里 URL 写两遍、后面还挂着系统错误码，
      // 简洁视图整屏都是它，用户既读不懂也没法行动。「丰富」里保留原文。
      if (/^检查更新失败：/.test(out)) {
        const rest = out.replace(/^检查更新失败：\S+\s*→\s*\S*?:?\s*/, "");
        if (/10060|超时|timed out|没有正确答复/i.test(rest)) out = "检查更新失败：连不上更新站（连接超时）";
        else if (/11001|Dns|dns/i.test(rest)) out = "检查更新失败：域名解析失败（可能没连校园网）";
        else if (/证书|certificate/i.test(rest)) out = "检查更新失败：证书校验不通过";
        else out = "检查更新失败：" + rest.slice(0, 60);
      }
      return out;
    },
  },
  // 巡查：只留「在等网络 / 重试」，「刚刚跑过 / 在线无事」是心跳噪声
  WATCH: { cls: "s-probe", keep: (t) => /重试|失败|异常/.test(t) },
  RETRY: { cls: "s-probe" },
};

const LOG_STAGE_FALLBACK = { cls: "s-probe" };

function logStage(key) {
  return LOG_STAGES[key] || LOG_STAGE_FALLBACK;
}

function keepLogLine(tag, text) {
  if (LOG_NOISE_RE.test(text)) return false;
  // 带 ! 的阶段（WIFI! / UPDATE!）本身就是错误；错误关键词一律保留
  if (tag.endsWith("!") || LOG_ERROR_RE.test(text)) return true;
  const rule = logStage(tag.toUpperCase());
  return rule.keep ? rule.keep(text) : true;
}

// 简洁视图的正文压缩：按阶段规则执行；丰富视图不调用，保持原文
function formatLogText(key, text) {
  const fmt = logStage(key).format;
  return fmt ? fmt(text) : text;
}

// 没有时间戳的行是上一条的续行（多行 detail）：上一条保留才跟着保留
function filterLogLines(lines) {
  const out = [];
  let keepPrev = false;
  for (const raw of lines) {
    const m = raw.match(LINE_RE);
    if (!m) {
      if (keepPrev) out.push(raw);
      continue;
    }
    keepPrev = keepLogLine(m[4] || "", m[5] || "");
    if (keepPrev) out.push(raw);
  }
  return out;
}

function esc(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

// 唯一允许写 innerHTML 的入口：security-check 会统计 `.innerHTML =` 的出现次数，只允许这一处。
// 新增渲染一律走 setHTML，传入的 HTML 必须已逐段转义。
function setHTML(el, html) {
  el.innerHTML = html;
}

function renderLogs(lines) {
  if (!Array.isArray(lines)) return;
  lastLogLines = lines;
  // 复制始终给完整内容：简洁模式只是少看，不该让排障时丢证据
  logText = lines.join("\n");
  const shown = richLog ? lines : filterLogLines(lines);

  // 要到的比给的少，说明已经到头了（按原始行数判断，与筛选无关）
  el.more.hidden = lines.length < logLimit || logLimit >= LOG_MAX;

  if (!shown.length) {
    setHTML(el.logs, richLog
      ? '<div class="log-empty">还没有记录</div>'
      : '<div class="log-empty">暂无需要关注的记录，点右上角按钮切换到「丰富」查看全部</div>');
    return;
  }

  const box = el.logs;
  // 正在往上翻历史时，别被 30 秒心跳拽回底部
  const atBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 40;
  const prevTop = box.scrollTop;

  setHTML(el.logs, shown.map((raw) => {
    const m = raw.match(LINE_RE);
    // 没有时间戳的行是上一条日志的续行（多行 detail），跨列铺满并用竖线标记从属
    if (!m) {
      return '<div class="line line-sub"><span class="msg">'
        + esc(String(raw).replace(/^\s+/, "")) + "</span></div>";
    }
    let time = "", tag = "", text = raw, isErr = false;
    time = m[3] ? m[2] + "." + m[3] : m[2];
    tag = m[4] || "";
    text = m[5] || "";
    isErr = tag.endsWith("!");
    const key = tag.replace("!", "").toUpperCase();
    // 简洁视图收掉诊断尾巴；具体规则在 LOG_STAGES[key].format
    if (!richLog) text = formatLogText(key, text);
    const cls = "tag " + (isErr ? "s-err" : logStage(key).cls);
    // 阶段标签放在正文容器内部，才能紧跟正文、不留列间空白
    return '<div class="line"><span class="t">' + esc(time) + '</span>'
      + '<div class="msg"><span class="' + cls + '">' + esc(tag) + "</span>"
      + esc(text) + "</div></div>";
  }).join(""));

  box.scrollTop = atBottom ? box.scrollHeight : prevTop;
}

// 按当前展开深度重新读日志（只在点了「加载更早」或已展开时用）
async function refreshLogs() {
  try {
    renderLogs(await invoke("read_logs", { limit: logLimit }));
  } catch (_) {
    // 读失败就保留当前内容，不清空
  }
}

// 右上角「简洁 / 丰富」：按钮显示当前模式，点一下切换。
// 不弹说明、不占额外空间，普通用户默认看不到调试信息。
function syncLogMode() {
  if (!el.logMode) return;
  const rich = richLog;
  el.logMode.textContent = rich ? "丰富" : "简洁";
  el.logMode.title = rich
    ? "当前显示完整日志，点击切换为简洁"
    : "当前只显示重要信息，点击查看完整日志";
  el.logMode.setAttribute("aria-label", el.logMode.title);
}

// ---------- 状态渲染 ----------
function syncAuto() {
  el.autoSwitch.classList.toggle("on", el.auto.checked);
}

// 未配置时用引导卡顶替状态卡：让新手看到「现在该做什么」，而不是「未登录」
function renderGuide(state) {
  const need = !state.username || !state.passwordSaved;
  el.guideCard.hidden = !need;
  el.statusCard.hidden = need;
  if (!need) return;

  const net = !!state.reachable;
  el.gs1.className = net ? "done" : "cur";
  el.gs1.querySelector(".dot").textContent = net ? "✓" : "1";
  el.gs1Hint.textContent = net
    ? "检测到门户，网络可以访问"
    : "没连上校园网。先连接 iHBUT，或插网线";

  el.gs2.className = net ? "cur" : "todo";
  el.gs3.className = "todo";
}

// 门户回 wait 时的有限复查：间隔递增，最多 3 轮；拿到明确结果立即停止。
// 只在"门户明确回 wait"时启动——在线、未登录、网络失败都不重试。
function schedulePendingCheck() {
  if (pendingTimer || pendingTries >= PENDING_DELAYS.length) return;
  const delay = PENDING_DELAYS[pendingTries++];
  pendingTimer = setTimeout(async () => {
    pendingTimer = null;
    if (busy) return;
    const revision = stateRevision;
    try {
      // 用带日志的复查命令：日志里能看到"界面复查开始/结束"，
      // 才能判断「确认中」最终有没有落定；30 秒心跳仍走静默的 refresh_state。
      const st = await fetchState("confirm_pending_state");
      applyStateResponse(st, revision);
    } catch (_) {}
  }, delay);
}

function render(state, revision = stateRevision) {
  if (!state) return;
  // 一次性标志先消费：这份响应即使已经过期，"该弹更新"也不能丢。
  if (state.openUpdate) openUpdateFromServer();
  lastState = state;

  if (state.version && el.ver) el.ver.textContent = "v" + state.version;
  renderGuide(state);

  const on = !!state.online;
  // 门户回 wait 表示"还没确认"，既不能显示在线也不能显示未登录
  const pending = !on && !!state.pending;
  el.badge.className = "badge" + (on ? " online" : pending ? " pending" : "");
  el.badgeText.textContent = on ? "在线" : pending ? "确认中" : "未登录";
  el.statusText.textContent = on ? "已连接" : pending ? "确认中" : "未登录";
  el.pulse.className = "pulse" + (on ? "" : pending ? " pending" : " off");

  if (on || !pending) {
    // 状态已经明确：停掉未走完的复查，计数清零
    pendingTries = 0;
    if (pendingTimer) {
      clearTimeout(pendingTimer);
      pendingTimer = null;
    }
  } else {
    schedulePendingCheck();
  }

  // 草稿在失焦后也保留；较早发出的状态请求不能覆盖后续操作。
  if (revision === stateRevision) {
    if (!userEdited && document.activeElement !== el.user) el.user.value = state.username || "";
    if (!opEdited && document.activeElement !== el.op) el.op.value = state.operator || "YD";
    if (!settingsTask) {
      actualAutoStart = !!state.autoStart;
      el.auto.checked = actualAutoStart;
      syncAuto();
    }
  }


  // 展开状态下不能被 30 秒心跳缩回 500 行
  if (logLimit > LOG_PAGE) refreshLogs();
  else renderLogs(state.logs);

  if (state.logPath) {
    el.logpath.textContent = state.logPath;
    el.folder.title = state.logPath;
  }
  // 节流倒计时正在走、正在执行手动操作、或一次性提示还在最短停留期内，心跳别把它盖掉
  if (state.lastMessage && !busy && !throttleTimer && Date.now() >= msgHoldUntil) {
    setMsg(state.lastMessage, on ? "ok" : "");
  }
}

function setBusy(on) {
  busy = on;
  [el.login, el.logout, el.portal, el.portalGuide, el.op, el.auto].forEach((b) => { if (b) b.disabled = on; });
}

// 首次登录成功后说明一次「密码存在哪」，关掉即写标记，此后不再出现
function maybeShowPwdNote() {
  try {
    if (localStorage.getItem("pwdNoteSeen") === "1") return;
  } catch (_) {
    return; // 存储不可用就别弹，否则每次登录都烦人
  }

  const mask = document.createElement("div");
  mask.className = "mask2";
  setHTML(mask, `
    <div class="pnote">
      <div class="pnote-head">
        <div class="pnote-ico">
          <svg viewBox="0 0 24 24" width="17" height="17" fill="none" stroke="currentColor"
               stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">
            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
          </svg>
        </div>
        <div class="pnote-title">你的密码是怎么存的</div>
        <button class="pnote-x" type="button" aria-label="关闭">&#10005;</button>
      </div>
      <div class="pnote-body">
        <div class="pnote-lead">
          凭据用 <b>Windows DPAPI</b> 加密后存在本机，只有当前用户能解开。
        </div>
        <ul class="pnote-list">
          <li>换用户、换电脑都解不开，文件拷走也没用</li>
          <li>不上传任何数据，密码只提交给学校门户</li>
          <li>想彻底清除：注销后删掉配置目录的 <b>.cred</b></li>
        </ul>
      </div>
      <div class="pnote-foot">
        <span class="pnote-hint">关闭后不再提示</span>
        <button class="btn btn-primary pnote-ok" type="button">知道了</button>
      </div>
    </div>`);

  function close() {
    mask.remove();
    try { localStorage.setItem("pwdNoteSeen", "1"); } catch (_) {}
    document.removeEventListener("keydown", onKey);
  }
  function onKey(e) {
    if (e.key === "Escape") close();
  }

  mask.querySelector(".pnote-x").onclick = close;
  mask.querySelector(".pnote-ok").onclick = close;
  // 点遮罩空白处也关掉
  mask.onclick = (e) => { if (e.target === mask) close(); };
  document.addEventListener("keydown", onKey);

  document.body.appendChild(mask);
}

// 同一份状态可能有多个请求并行（心跳、窗口焦点、登录/注销）。
// 按"谁后发起谁生效"排序：迟到的旧响应直接丢掉，否则它会把刚操作完的在线状态、
// 日志和提示改回操作前的样子，用户看到的就是"登录成功了又变回未登录"。
async function fetchState(fn, args) {
  const seq = ++stateSeq;
  const state = await invoke(fn, args || {});
  if (seq < appliedSeq) return null;
  appliedSeq = seq;
  return state;
}

function applyStateResponse(state, revision) {
  if (!state || revision !== stateRevision) return false;
  render(state, revision);
  return true;
}

async function call(fn, args, okText) {
  if (busy) return;
  clearThrottle();
  msgHoldUntil = 0; // 新操作立即接管提示，不等上一条的停留期
  setBusy(true);
  setMsg("处理中…");
  try {
    // 先排空设置写入，防止旧设置在登录完成后覆盖新账号的运营商。
    const submittedRevision = formRevision;
    if (settingsTask) await settingsTask;
    const revision = ++stateRevision;
    const state = await fetchState(fn, args);
    if (!state) return; // 已经有更新的状态生效，这份结果作废
    if (fn === "login" && state.online && submittedRevision === formRevision) {
      userEdited = false;
      opEdited = false;
    }
    render(state, revision);
    if (okText) setMsgHold(okText, "ok");
    // 首次登录成功后说明一次密码存在哪，之后不再打扰
    if (fn === "login" && state.online) maybeShowPwdNote();
  } catch (e) {
    const raw = errText(e);
    const th = parseThrottle(raw);
    if (th) startThrottle(th.left, th.text);
    else setMsgHold(raw, "err", 6000);
  } finally {
    setBusy(false);
  }
}

// ---------- 交互 ----------
el.eye.onclick = () => {
  const hidden = el.pwd.type === "password";
  el.pwd.type = hidden ? "text" : "password";
  el.eye.textContent = hidden ? "隐藏" : "显示";
};

// 回填默认显示为圆点；聚焦时全选，直接输入即可替换旧密码。
el.pwd.addEventListener("focus", () => el.pwd.select());

el.login.onclick = () => {
  const username = el.user.value.trim();
  // 密码留空是有意义的：后端会回退到已保存的密码。
  // 前端不拦，免得同一件事有两套规则（后端那段 fallback 会变成死代码）。
  const password = el.pwd.value;
  if (!username) return setMsg("请填写学号", "err");
  const operator = suffixOperator(username) || el.op.value;
  call("login", { username, password, operator }, "登录成功");
};

// 表单只有一个动作，输完密码按回车是肌肉记忆
[el.user, el.pwd].forEach((input) => {
  input.addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      el.login.click();
    }
  });
});

// 学号里带了运营商后缀就顺手把下拉切过去（`@cmcc` 粘进来很常见）。
// 后缀最终由后端剥掉，并以后缀为准选择运营商，所以这里只做展示、不写配置。
function suffixOperator(username) {
  const m = username.trim().match(/@(cmcc|ctcc|cucc)$/i);
  return m ? { cmcc: "YD", ctcc: "DX", cucc: "LT" }[m[1].toLowerCase()] : null;
}

// 学号比较只认纯学号：后端会剥掉 `@cmcc` 这类运营商后缀
function uidOf(s) {
  return String(s || "").trim().replace(/@(cmcc|ctcc|cucc)$/i, "").toLowerCase();
}

el.user.addEventListener("input", () => {
  userEdited = true;
  opEdited = true;
  formRevision++;
  if (!pwdEdited && el.pwd.value && uidOf(el.user.value) !== pwdAutoUser) {
    el.pwd.value = "";
    pwdAutoUser = "";
  }
  const operator = suffixOperator(el.user.value);
  if (operator) el.op.value = operator;
});
el.pwd.addEventListener("input", () => { pwdEdited = true; formRevision++; });

async function fillSavedPassword(state) {
  const revision = formRevision;
  try {
    const saved = await invoke("get_saved_password");
    if (saved && !pwdEdited && revision === formRevision
        && document.activeElement !== el.pwd
        && uidOf(el.user.value) === uidOf(state.username)) {
      el.pwd.value = saved;
      pwdAutoUser = uidOf(state.username);
    }
  } catch (_) { /* 读取失败时保留输入框，让用户自行输入。 */ }
}

el.logout.onclick = () => {
  if (!logoutArm) {
    logoutArm = true;
    el.logout.textContent = "确认注销";
    setMsg("注销会断开当前网络，再点一次确认", "warn");
    clearTimeout(logoutTimer);
    logoutTimer = setTimeout(() => {
      logoutArm = false;
      el.logout.textContent = "注销";
      setMsg("");
    }, 6000);
    return;
  }
  clearTimeout(logoutTimer);
  logoutArm = false;
  el.logout.textContent = "注销";
  call("logout", {}, "已注销");
};

el.portal.onclick = () => call("open_portal", {}, "已打开认证页");
el.portalGuide.onclick = () => call("open_portal", {}, "已打开认证页");

// 设置改完立即保存，不占额外的按钮位置
function saveSettings() {
  if (busy) return;
  settingsPending = {
    username: el.user.value.trim(),
    operator: suffixOperator(el.user.value) || el.op.value,
    autoStart: el.auto.checked,
  };
  ++stateRevision;
  if (settingsTask) return settingsTask;
  // 同一轮事件合并，后续变更只保留最新快照；始终只有一个写请求。
  settingsTask = Promise.resolve().then(async () => {
    while (settingsPending) {
      const args = settingsPending;
      settingsPending = null;
      const revision = stateRevision;
      let error = null;
      try {
        const state = await fetchState("set_settings", args);
        if (state) {
          actualAutoStart = !!state.autoStart;
          applyStateResponse(state, revision);
        }
      } catch (e) {
        error = errText(e);
        try {
          const state = await fetchState("get_app_state");
          if (state) {
            actualAutoStart = !!state.autoStart;
            applyStateResponse(state, revision);
          }
        } catch (refreshError) {
          error += "；读取实际自启状态失败：" + errText(refreshError);
        }
      }
      if (!settingsPending) {
        el.auto.checked = actualAutoStart;
        syncAuto();
        setMsg(error || "设置已保存", error ? "err" : "ok");
      }
    }
  }).finally(() => { settingsTask = null; });
  return settingsTask;
}

el.auto.addEventListener("change", () => {
  syncAuto();
  saveSettings();
});
el.op.addEventListener("change", () => {
  opEdited = true;
  formRevision++;
  saveSettings();
});

// 运营商：控件不换（value / disabled / change 都有人在用），只把原生弹窗
// 换成和复制条数同一套菜单。拦 mousedown 即可——它比 click 早，能挡住原生
// 下拉展开，控件本身的取值和事件链完全不受影响。
function openOperatorMenu() {
  const items = Array.from(el.op.options).map((o) => ({ value: o.value, label: o.textContent }));
  openPicker(el.op, items, el.op.value, (v) => {
    el.op.value = v;
    el.op.dispatchEvent(new Event("change"));
  }, { matchWidth: true });
}

el.op.addEventListener("mousedown", (e) => {
  if (el.op.disabled) return;
  e.preventDefault();
  if (!pickerMenu.hidden) { closePicker(); return; }
  openOperatorMenu();
});

el.op.addEventListener("keydown", (e) => {
  if (el.op.disabled) return;
  if (!["Enter", " ", "ArrowDown", "ArrowUp"].includes(e.key)) return;
  e.preventDefault();
  openOperatorMenu();
});

el.more.onclick = () => {
  logLimit = Math.min(logLimit + LOG_PAGE, LOG_MAX);
  refreshLogs();
};

el.logMode.onclick = () => {
  richLog = !richLog;
  try {
    localStorage.setItem(LOG_MODE_KEY, richLog ? "rich" : "simple");
  } catch (_) { /* 存不下就只影响下次启动 */ }
  syncLogMode();
  renderLogs(lastLogLines);
};

// 只取最近 N 行：一条微信消息塞不下两千行，而排障通常只看最近几次运行。
// 从最新往回数，且只在「以 [ 开头」的记录起点处截断——多行记录（分段汇总、
// 异常栈）被从中间切开就废了。
//
// 复制默认脱敏：日志只落在本机时原样保留（排查要看得到全零 MAC 这种真值），
// 但复制出去多半是发给别人，学号、内网地址、机器名就该收一收。分级保留到
// 「够判断」为止：学号留入学年、IP 留前两段、MAC 留厂商前缀。
const RAW_KEY = "ihbut.copyRaw";
let copyRaw = false;
try {
  // 空串/未设置都表示脱敏；只有明确选过"保留原始值"才给原样
  copyRaw = localStorage.getItem(RAW_KEY) === "1";
} catch (_) { /* 禁用本地存储时保持默认脱敏 */ }

// 11 位学号：19/20 开头 + 9 位数字。前后不能再接数字或小数点，
// 否则会把 172.16.54.18 这类地址的某一段卷进来。
const RE_STUDENT_ID = /(?<![\d.])((?:19|20)\d{2})\d{7}(?![\d])/g;
const RE_IPV4 = /\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b/g;
const RE_MAC = /\b([0-9a-f]{2})[-:]([0-9a-f]{2})[-:]([0-9a-f]{2})[-:]([0-9a-f]{2})[-:]([0-9a-f]{2})[-:]([0-9a-f]{2})\b/gi;
// 日志里会带安装路径（`C:\Users\fu\AppData\...`），用户名一并盖掉
// 单反斜杠（普通路径）与双反斜杠（JSON 转义后的参数行）都要盖
const RE_WIN_USER = /([A-Za-z]:\\Users\\)([^\\\s"']+)/g;
const RE_WIN_USER_ESC = /([A-Za-z]:\\\\Users\\\\)([^\\\s"']+)/g;
// 启动行的"用户=xxx"是 Windows 账户名，不在这条路径里，单独盖
const RE_LOG_USER = /(用户=)([^\s]+)/g;
// RSA 行会打出 MAC 提示值，配合明文长度足以反推密码长度，一并盖掉
const RE_MAC_HINT = /(MAC提示)(\d+)/g;

function maskIp(_match, a, b) {
  return `${a}.${b}.*.*`;
}

function maskMac(match, ...groups) {
  const six = groups.slice(0, 6).map((g) => g.toLowerCase());
  // 全零是占位地址、全 ff 是广播：它们本身就是故障线索，遮了反而看不出问题
  if (six.every((g) => g === "00") || six.every((g) => g === "ff")) return match;
  const [a, b, c] = groups;
  return `${a}-${b}-${c}-**-**-**`;
}

function redactLine(line) {
  return line
    .replace(RE_WIN_USER, "$1***")
    .replace(RE_WIN_USER_ESC, "$1***")
    .replace(RE_LOG_USER, "$1***")
    .replace(RE_MAC_HINT, "$1***")
    .replace(RE_MAC, maskMac)
    .replace(RE_IPV4, maskIp)
    .replace(RE_STUDENT_ID, "$1***");
}

function buildCopyText(lines, limit, redact) {
  const total = lines.length;
  let kept = lines;
  let dropped = 0;
  if (limit && total > limit) {
    let start = total - limit;
    while (start < total && !lines[start].startsWith("[")) start += 1;
    kept = lines.slice(start);
    dropped = start;
  }
  const body = redact ? kept.map(redactLine) : kept;
  const notes = [];
  if (dropped > 0) {
    notes.push(`已省略更早 ${dropped} 行；完整日志见 ${el.logpath.textContent || "安装目录下 app.log"}`);
  }
  if (redact) {
    // 写在正文前，免得收到日志的人把星号当成程序坏了
    notes.push("复制时已脱敏：学号留前 4 位、IP 留前两段、MAC 留厂商前缀，Windows 用户名已隐去");
  }
  const head = notes.length ? `…（${notes.join("；")}）` : null;
  return { text: (head ? [head, ...body] : body).join("\n"), kept: body.length, dropped };
}

// 条数菜单：自绘而不是原生 select —— 系统菜单是白底直角的方块，
// 和这套浅色圆角控件放在一起太硬。挂在 body 上定位于按钮上方，避免被卡片裁掉。
// 通用小菜单：复制条数、运营商共用一套，样式和交互只有一个来源。
// 挂在 body 上 fixed 定位——卡片的圆角会裁掉内部绝对定位的元素。
const pickerMenu = document.createElement("div");
pickerMenu.className = "copy-menu";
pickerMenu.hidden = true;
document.body.appendChild(pickerMenu);

let pickerOnPick = null;
let pickerAnchor = null;

const copyLabel = (n) => (n === 0 ? "全部" : `${n} 行`);

/// `anchor` 被点开的控件；`align` 为 right 时菜单右边缘对齐（窄按钮用）；
/// `matchWidth` 让菜单至少和控件一样宽（表单字段用）。
/// 菜单项支持三种形态：普通项 `{value,label}`、显式勾选 `{value,label,on}`、
/// 分隔线 `{sep:true}`。
function openPicker(anchor, items, current, onPick, opts = {}) {
  pickerMenu.style.minWidth = opts.matchWidth
    ? `${Math.round(anchor.getBoundingClientRect().width)}px`
    : "";
  setHTML(pickerMenu, items.map((it) => {
    if (it.sep) return '<div class="copy-sep"></div>';
    const on = it.on === undefined ? it.value === current : it.on;
    return `<div class="copy-item${on ? " on" : ""}" data-v="${esc(it.value)}">`
      + `<span>${esc(it.label)}</span><span class="tick">✓</span></div>`;
  }).join(""));
  pickerMenu.hidden = false;
  pickerAnchor = anchor;
  pickerOnPick = onPick;
  anchor.setAttribute("aria-expanded", "true");

  const r = anchor.getBoundingClientRect();
  const w = pickerMenu.offsetWidth;
  const h = pickerMenu.offsetHeight;
  // 默认贴着控件下方；下面放不下就翻到上方（工具条在窗口底部时走这条）
  let top = r.bottom + 4;
  if (top + h > window.innerHeight - 8) top = Math.max(8, r.top - h - 4);
  const rawLeft = opts.align === "right" ? r.right - w : r.left;
  const left = Math.max(8, Math.min(window.innerWidth - w - 8, rawLeft));
  pickerMenu.style.left = `${Math.round(left)}px`;
  pickerMenu.style.top = `${Math.round(top)}px`;
}

function closePicker() {
  pickerMenu.hidden = true;
  if (pickerAnchor) pickerAnchor.setAttribute("aria-expanded", "false");
  pickerAnchor = null;
  pickerOnPick = null;
}

function syncCopyLimitUI() {
  el.copyLimit.title = `每次复制 ${copyLabel(copyLimit)}${copyRaw ? "" : "（已脱敏）"}`;
}

function loadCopyLimit() {
  const saved = Number(localStorage.getItem(COPY_KEY));
  return COPY_PRESETS.includes(saved) ? saved : COPY_DEFAULT;
}

el.copyLimit.onclick = (e) => {
  e.stopPropagation();
  if (!pickerMenu.hidden) { closePicker(); return; }
  // 前缀区分两类动作：条数用 `n:`，脱敏开关用 `raw`
  const items = COPY_PRESETS.map((n) => ({ value: `n:${n}`, label: copyLabel(n), on: n === copyLimit }));
  items.push({ sep: true }, { value: "raw", label: "隐藏账号与地址", on: !copyRaw });
  openPicker(
    el.copyLimit,
    items,
    null,
    (v) => {
      if (v === "raw") {
        copyRaw = !copyRaw;
        try { localStorage.setItem(RAW_KEY, copyRaw ? "1" : ""); } catch (_) { /* 记不住只影响下次 */ }
        syncCopyLimitUI();
        setMsg(copyRaw ? "复制时保留原始账号与地址" : "复制时隐藏账号与地址", "");
        return;
      }
      copyLimit = Number(v.slice(2));
      try { localStorage.setItem(COPY_KEY, String(copyLimit)); } catch (_) { /* 记不住只影响下次 */ }
      syncCopyLimitUI();
      setMsg(`复制条数：${copyLimit === 0 ? "全部已加载" : copyLimit + " 行"}`, "");
    },
    { align: "right" }
  );
};

// 点菜单项
pickerMenu.onclick = (e) => {
  const item = e.target.closest(".copy-item");
  if (!item || !pickerOnPick) return;
  const pick = pickerOnPick;
  const value = item.dataset.v;
  closePicker();
  pick(value);
};

document.addEventListener("pointerdown", (e) => {
  if (pickerMenu.hidden) return;
  if (pickerMenu.contains(e.target)) return;
  if (pickerAnchor && pickerAnchor.contains(e.target)) return;
  closePicker();
});

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && !pickerMenu.hidden) closePicker();
});

el.copy.onclick = async () => {
  const { text, kept, dropped } = buildCopyText(lastLogLines, copyLimit, !copyRaw);
  try {
    await navigator.clipboard.writeText(text);
    const tail = copyRaw ? "" : "，已脱敏";
    setMsg(
      dropped > 0
        ? `已复制最近 ${kept} 行（省略更早 ${dropped} 行${tail}，可在下拉中调整）`
        : `已复制全部 ${kept} 行（${copyRaw ? "原始内容" : "已脱敏"}）`,
      "ok"
    );
  } catch (_) {
    setMsg("复制失败，请手动选中复制", "err");
  }
};

el.folder.onclick = async () => {
  try { await invoke("open_log_dir"); }
  catch (e) { setMsg("打开目录失败：" + errText(e), "err"); }
};

el.clear.onclick = async () => {
  try {
    await invoke("clear_logs");
    logLimit = LOG_PAGE;
    renderLogs(await invoke("read_logs", { limit: logLimit }));
    setMsg("日志已清空", "ok");
  } catch (e) { setMsg("清空失败：" + errText(e), "err"); }
};

// 启动时按上次选择同步一下开关文案（默认「简洁」）与复制条数
syncLogMode();
copyLimit = loadCopyLimit();
syncCopyLimitUI();

// ---------- 启动 ----------
// 高 DPI 下 Tauri 用错缩放因子建窗（实测 1.25 vs 实际 1.75），
// CSS 视口被压到 715px，两栏布局挤成一团。这里按实测 dpr 换算成物理像素重设一次。
(async () => {
  try {
    const dpr = window.devicePixelRatio || 1;
    const cssW = Math.min(1000, screen.availWidth * 0.92);
    const cssH = Math.min(580, screen.availHeight * 0.86);
    await invoke("fit_window", {
      width: Math.round(cssW * dpr),
      height: Math.round(cssH * dpr),
    });
  } catch (_) { /* 尺寸调整失败不影响主流程 */ }
})();

(async () => {
  try {
    const revision = stateRevision;
    const state = await fetchState("get_app_state");
    if (!state) return;
    // 先弄清这次窗口是不是被更新提示拉起来的：render 里可能立刻打开弹层
    try { openedForUpdate = await invoke("update_launch"); } catch (_) {}
    render(state, revision);
    await fillSavedPassword(state);
    if (state.online) setMsg("当前在线", "ok");
    // 刚更新完：明确告诉用户"换了新版本"，否则只会觉得窗口闪了一下
    if (state.justUpdated) setMsgHold("已更新到 v" + state.justUpdated, "ok", 6000);
    // 上次程序内更新失败：主程序当时已经退出、助手的报错没人看得到，这里补上
    if (state.updateFailed) setMsgHold(state.updateFailed, "err", 9000);
    // 首屏不再阻塞等会话建立；wait 的复查由 render 统一调度（有限次、递增间隔）
  } catch (e) {
    setMsg("初始化失败：" + errText(e), "err");
  }
})();

// 静默刷新在线状态：30 秒一次（只读接口，不影响上网）。
// 切回窗口时也补一次——WebView2 在窗口最小化/被遮挡时会把定时器降频，
// 回来时恰好没到点的概率不低，用户看到的就是"状态没跟着变"。
let lastRefreshAt = 0;

async function silentRefresh() {
  if (busy) return;
  // 焦点事件很密（点输入框、切标签都会来），10 秒内不重复打门户
  if (Date.now() - lastRefreshAt < 10000) return;
  lastRefreshAt = Date.now();
  const revision = stateRevision;
  try {
    const st = await fetchState("refresh_state");
    if (st) render(st, revision);
  } catch (_) {}
}

setInterval(silentRefresh, 30000);
window.addEventListener("focus", silentRefresh);

// ---------- 更新 ----------
let updInfo = null;
let updBusy = false;
let updTimer = null;
let updPct = 0;
let updCheck = null;
let updOpen = null;

// 启动检查、通知和手动检查共用同一个进行中的请求。
function checkUpdateOnce() {
  if (!updCheck) {
    updCheck = invoke("check_update").finally(() => { updCheck = null; });
  }
  return updCheck;
}

// notes 支持用换行分隔多条：一行一条，避免所有变更挤成一段
function renderNotes(notes) {
  const items = String(notes || "")
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean);
  if (items.length <= 1) {
    el.updNotes.className = "pnote-lead";
    el.updNotes.textContent = items[0] || "包含性能与稳定性改进。";
    return;
  }
  el.updNotes.className = "pnote-lead upd-list";
  setHTML(el.updNotes,
    "<ul>" + items.map((t) => "<li>" + esc(t) + "</li>").join("") + "</ul>");
  requestAnimationFrame(syncNotesFade);
}

// 列表是否还有未露出的内容：只有这时才显示底部渐隐
function syncNotesFade() {
  if (!el.updNotes.classList.contains("upd-list")) return;
  const more =
    el.updNotes.scrollHeight - el.updNotes.scrollTop - el.updNotes.clientHeight > 2;
  el.updNotes.classList.toggle("has-more", more);
}

el.updNotes.addEventListener("scroll", syncNotesFade);

function fmtMB(n) {
  return (n / 1048576).toFixed(1) + " MB";
}

function showUpd(show) {
  el.updMask.hidden = !show;
}

function resetUpdDialog(info) {
  updInfo = info;
  updBusy = false;
  el.updVer.textContent = "v" + info.version;
  renderNotes(info.notes);
  el.updFill.style.width = "0%";
  updPct = 0;
  el.updBar.classList.remove("on");
  el.updBar.classList.remove("indet");
  el.updStat.className = "upd-stat";
  el.updStat.textContent = "确认后将下载并静默安装，程序会退出并重启；配置和密码保留。";
  invoke("update_signature_enabled").then((enabled) => {
    if (!updBusy) el.updStat.textContent += enabled
      ? " 更新清单须通过发布者签名验证。"
      : " 当前尚未启用发布者签名验证，仅使用 HTTPS 和 SHA256 校验。";
  }).catch(() => {});
  el.updGo.textContent = "立即更新";
  if (el.updManual) el.updManual.hidden = true;
  [el.updGo, el.updLater, el.updX].forEach((b) => { if (b) b.disabled = false; });
}

function openUpdate(info) {
  // 只要弹过就算提醒过：不论来自自动检查、点胶囊还是点版本号，
  // 同一版本下次启动不再自动弹。
  try { localStorage.setItem("updPrompted", info.version); } catch (_) {}
  resetUpdDialog(info);
  showUpd(true);
  // 开机时窗口常被浏览器、启动项盖住：顶到前面并闪任务栏，避免"弹了但没人看见"
  if (openedForUpdate) invoke("bring_to_front").catch(() => {});
  // 弹层显示后再量一次高度，决定列表要不要渐隐
  requestAnimationFrame(syncNotesFade);
}

// 通知点击 / 版本号点击共用：先查一次，有新版本才弹
function openUpdateFromServer() {
  if (updBusy) return;
  if (updOpen) return updOpen;
  updOpen = (async () => {
    msgHoldUntil = 0; // 手动查更新，立即接管提示
    setMsg("正在检查更新…");
    try {
      const info = await checkUpdateOnce();
      // 等检查期间用户可能已从顶栏开始安装，迟到的结果不能重置进度。
      if (updBusy) return;
      if (info) {
        showUpdatePill(info);
        openUpdate(info);
      } else {
        // 手动检查确认已是最新：顶栏那个旧版本提示也该收起来
        if (updInfo) {
          updInfo = null;
          el.btnUpdate.hidden = true;
          el.btnUpdate.disabled = false;
        }
        setMsgHold("已是最新版本 " + el.ver.textContent, "ok", 2500);
      }
    } catch (e) {
      if (!updBusy) setMsgHold("检查更新失败：" + errText(e), "err", 6000);
    }
  })().finally(() => { updOpen = null; });
  return updOpen;
}

// 顶栏提示：只有真发现新版本才出现
function showUpdatePill(info) {
  updInfo = info;
  el.updateVer.textContent = "v" + info.version;
  el.btnUpdate.hidden = false;
  el.btnUpdate.disabled = false;
  el.btnUpdate.title = info.notes || "点击更新";
}

if (el.btnUpdate) {
  el.btnUpdate.onclick = () => {
    if (updBusy) return;
    if (updInfo) openUpdate(updInfo);
  };
}

// 由开机通知拉起的窗口：关掉弹层就把窗口一起收掉。
// 这类用户平时不主动开界面，登录完留一个空窗口在桌面上纯属碍事。
function dismissUpdate() {
  if (updBusy) return;
  showUpd(false);
  if (openedForUpdate) invoke("quit_app").catch(() => {});
}

if (el.updX) el.updX.onclick = dismissUpdate;
// 自动更新失败时给一条出口：用浏览器手动下载同一个安装包
if (el.updManual) el.updManual.onclick = () => {
  if (updInfo && updInfo.url) invoke("open_url", { url: updInfo.url });
};
if (el.updLater) el.updLater.onclick = dismissUpdate;
if (el.updMask) {
  el.updMask.onclick = (e) => { if (e.target === el.updMask) dismissUpdate(); };
}

if (el.updGo) el.updGo.onclick = async () => {
  if (!updInfo || updBusy) return;
  updBusy = true;
  [el.updGo, el.updLater, el.updX].forEach((b) => { if (b) b.disabled = true; });
  el.updGo.textContent = "更新中…";
  updPct = 0;
  el.updBar.classList.add("on");
  el.updBar.classList.add("indet");
  el.updFill.style.width = "0%";
  el.updStat.className = "upd-stat";
  el.updStat.textContent = "正在检查更新…";
  el.btnUpdate.disabled = true;
  el.btnUpdate.hidden = true;
  if (el.updManual) el.updManual.hidden = true;

  // 后端维护「已下载 / 总大小 / 阶段」三个值，这里按 250ms 拉一次。
  // 命令必须是 async 的：同步命令会在主线程执行，下载期间轮询根本回不来，
  // 界面就会永远停在第一句文案（这正是 0.7.0 之前的实际表现）。
  clearInterval(updTimer);
  updTimer = setInterval(async () => {
    try {
      const [done, total, stage] = await invoke("update_progress");
      // 1 检查 / 2 下载 / 3 校验 / 4 安装
      if (stage === 1) {
        el.updBar.classList.add("indet");
        el.updStat.textContent = "正在检查更新…";
        return;
      }
      if (stage === 3) {
        el.updBar.classList.remove("indet");
        updPct = 100;
        el.updFill.style.width = "100%";
        el.updStat.textContent = "下载完成，正在校验安装包…";
        return;
      }
      if (stage === 4) {
        el.updBar.classList.remove("indet");
        updPct = 100;
        el.updFill.style.width = "100%";
        el.updStat.textContent = "校验通过，正在安装，程序即将重新打开…";
        return;
      }
      if (!total) {
        // 还没拿到 Content-Length：用不确定态，别让进度条看起来"死"了
        el.updBar.classList.add("indet");
        el.updStat.textContent = done
          ? "已下载 " + fmtMB(done) + "（总大小未知）…"
          : "正在连接更新服务器…";
        return;
      }
      el.updBar.classList.remove("indet");
      const pct = Math.min(100, Math.round((done * 100) / total));
      // 轮询响应可能晚到：不允许把已经画出来的进度往回收
      if (pct < updPct) return;
      updPct = pct;
      el.updFill.style.width = pct + "%";
      el.updStat.textContent = "正在下载 " + fmtMB(done) + " / " + fmtMB(total) + "（" + pct + "%）";
    } catch (_) { /* 拉不到就继续保持上一条文案 */ }
  }, 250);

  try {
    await invoke("install_update");
    // 正常情况走不到这里：装好之后进程会被替换并自动重启
    el.updBar.classList.remove("indet");
    el.updFill.style.width = "100%";
    el.updStat.textContent = "正在安装，程序即将重新打开…";
  } catch (e) {
    clearInterval(updTimer);
    updTimer = null;
    updBusy = false;
    [el.updGo, el.updLater, el.updX].forEach((b) => { if (b) b.disabled = false; });
    el.updGo.textContent = "重试";
    el.updBar.classList.remove("on");
    el.updBar.classList.remove("indet");
    el.updStat.className = "upd-stat err";
    el.updStat.textContent = "更新失败：" + errText(e);
    if (el.updManual) el.updManual.hidden = false;
    el.btnUpdate.hidden = false;
    el.btnUpdate.disabled = false;
  }
};

// 点版本号手动查一次：自动检查失败时用户还有入口
if (el.ver) el.ver.onclick = openUpdateFromServer;

// 后端在「界面登录」里补连无线时会推阶段文案。
// 不推的话，用户点完登录只能看到"处理中…"，十几秒都不知道它在连 Wi-Fi。
if (window.__TAURI__ && window.__TAURI__.event) {
  window.__TAURI__.event.listen("login-phase", (e) => {
    const text = typeof e.payload === "string" ? e.payload : "";
    if (busy && text) setMsg(text);
  }).catch(() => { /* 事件不可用不影响登录本身 */ });
}

// 程序已经在运行时，通知点击会让后端发这个事件，直接打开更新弹层
if (window.__TAURI__ && window.__TAURI__.event) {
  window.__TAURI__.event.listen("open-update", async () => {
    try {
      // 与 render 共用后端 swap：事件已处理就清掉后备标志，避免心跳再次弹窗。
      if (await invoke("take_open_update")) openUpdateFromServer();
    } catch (_) { /* 标志仍可由后续状态刷新消费 */ }
  }).catch(() => { /* 监听失败时由状态刷新处理 */ });
}

// 更新检查的触发点：启动 2.5 秒后、每 30 分钟、窗口重新激活时（距上次超过 5 分钟）。
// 以前只有启动那一次，程序一直开着就永远发现不了新发布的版本。
// 仍然只查不打扰：失败静默，只有真发现新版才亮顶栏提示。
const UPD_POLL_MS = 30 * 60 * 1000;
const UPD_RECHECK_MS = 5 * 60 * 1000;
let updLastCheck = 0;

// 每个版本只自动弹一次更新弹层。
//
// 以前只亮顶栏那个小胶囊，用户得自己去点才会看到弹窗——不看顶栏就等于没有更新提醒。
// 点过「稍后」会记在本地，同一版本下次启动不再弹，避免每次开窗都被拦一下。
function promptUpdateOnce(info) {
  try {
    if (localStorage.getItem("updPrompted") === info.version) return;
  } catch (_) { /* 存储不可用时退化为每次都弹 */ }
  openUpdate(info);
}

async function autoCheckUpdate() {
  // 只在"正在安装"时停：以前 `|| updInfo` 会让发现一次新版后**永久**不再复查，
  // 用户点了「稍后」、服务端又发了更新或撤回了那版，界面还停在旧信息上。
  if (updBusy) return;
  if (Date.now() - updLastCheck < UPD_RECHECK_MS) return;
  updLastCheck = Date.now();
  try {
    const info = await checkUpdateOnce();
    if (updBusy) return;
    if (info) {
      showUpdatePill(info);
      // 弹层已经开着就别重置它（会把安装进度抹掉）
      if (!updOpen) promptUpdateOnce(info);
    } else if (updInfo) {
      // 服务端已经不提供这个版本（撤包，或本机已升级）：清掉过期胶囊
      updInfo = null;
      el.btnUpdate.hidden = true;
      el.btnUpdate.disabled = false;
    }
  } catch (_) {}
}

setTimeout(autoCheckUpdate, 2500);
setInterval(autoCheckUpdate, UPD_POLL_MS);
window.addEventListener("focus", autoCheckUpdate);
