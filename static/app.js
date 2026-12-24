const $ = (i) => document.getElementById(i);
let curFolder = 0;
let curModem = null;
let micStream = null;
let micCtx = null;
let micSending = false;
let lastMm = {};
const miUrl = (u) => u + (u.includes("?") ? "&" : "?") + "modem=" + (curModem ?? "");
const AUTH_HDR = location.username
  ? "Basic " + btoa(decodeURIComponent(location.username) + ":" + decodeURIComponent(location.password ?? ""))
  : null;

async function api(url, body) {
  const abs = new URL(miUrl(url), location.origin).href;
  const opt = body ? {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)} : {};
  if (AUTH_HDR) (opt.headers ??= {}).Authorization = AUTH_HDR;
  const r = await fetch(abs, opt);
  if (r.status === 401) { location.reload(); throw 0; }
  return r.json();
}

function toast(msg, type) {
  const t = $("toast");
  t.textContent = msg;
  t.className = "toast " + (type || "");
  clearTimeout(t._h);
  t._h = setTimeout(() => t.classList.add("hid"), 3400);
}

function busy(btn, on, txt) {
  if (on) { btn._t = btn.textContent; btn.disabled = true; btn.innerHTML = '<span class="spin"></span> ' + (txt || "جاري…"); }
  else { btn.disabled = false; btn.innerHTML = btn._t || btn.textContent; }
}

const esc = (s) => String(s ?? "").replace(/[&<>"]/g, (c) => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;"}[c]));
const escAttr = (s) => esc(s).replace(/'/g, "&#39;");

/* ================= أيقونات ================= */
const I = (n, cls = "i") => `<svg class="${cls}" aria-hidden="true"><use href="#i-${n}"/></svg>`;

function fmtBytes(n) {
  if (!n && n !== 0) return "—";
  const u = ["ب", "ك.ب", "م.ب", "ج.ب"];
  let i = 0, v = n;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return (i ? v.toFixed(1) : v) + " " + u[i];
}
const fmtDt = (d) => {
  if (!d) return "—";
  const m = String(d).match(/(\d{4})-(\d{2})-(\d{2}) (\d{2}):(\d{2})/);
  return m ? `${m[4]}:${m[5]} · ${m[3]}/${m[2]}` : d;
};
const fmtDur = (s) => {
  const m = Math.floor((s || 0) / 60), ss = (s || 0) % 60;
  return `${String(m).padStart(2, "0")}:${String(ss).padStart(2, "0")}`;
};

/* ================= التبويبات ================= */
function showTab(id) {
  document.querySelectorAll(".tabsec").forEach((s) => { s.hidden = s.dataset.tab !== id; });
  document.querySelectorAll("#tabBar .tab").forEach((t) => t.classList.toggle("on", t.dataset.tab === id));
  if (id === "sms") loadInbox(curFolder);
  if (id === "calls") renderCallLog();
  if (id === "ussd") { renderUssdPresets(); renderUssdGuide(); }
  if (id === "consumption") { loadConsumption(); }
}

/* ================= الحالة اللحظية (SSE) ================= */
let es = null;
const QA = new URLSearchParams(location.search).has("qa");
function openSSE() {
  if (QA) return;
  if (es) es.close();
  es = new EventSource(new URL("/api/stream?modem=" + (curModem ?? ""), location.origin).href);
  if (AUTH_HDR) es.onerror = () => setTimeout(openSSE, 3000);
  es.onmessage = (e) => {
    try {
      const d = JSON.parse(e.data);
      if (d.mm) renderLive(d.mm);
      if (d.sms) smsCounters(d.sms);
      if (d.call) renderCall(d.call);
    } catch (err) {}
  };
}

function renderLive(mm) {
  const prev = lastMm;
  lastMm = mm;
  if (mm.op) $("chipOp").textContent = mm.op || "—";
  $("chipTech").textContent = mm.tech || "—";
  $("chipState").textContent = mm.state || "—";
  const pct = mm.sig ?? 0;
  const arc = $("gArc");
  const C = 2 * Math.PI * 84;
  arc.style.strokeDasharray = `${(pct / 100) * C} ${C}`;
  arc.className = "g-arc " + (pct >= 66 ? "hi" : pct >= 33 ? "mid" : "low");
  $("gPct").textContent = pct + "%";
  const dbm = mm.signal?.dbm ?? (pct ? Math.round(-113 + (pct / 100) * 62) : null);
  $("gDbm").textContent = dbm ? `${dbm} dBm` : "—";
  $("gWord").textContent = pct >= 90 ? "ممتاز" : pct >= 66 ? "قوي" : pct >= 33 ? "متوسط" : pct ? "ضعيف" : "مافيش شبكة";
  const h = [];
  try { h = JSON.parse(localStorage["mwHist." + curModem] || "[]"); } catch (e) {}
  h.push([Date.now(), pct]);
  if (h.length > 60) h = h.slice(-60);
  localStorage["mwHist." + curModem] = JSON.stringify(h);
  const w = 300;
  const pts = h.map((p, i) => `${(i / Math.max(1, h.length - 1)) * w},${60 - (p[1] / 100) * 55 - 2}`).join(" ");
  $("sparkLine").setAttribute("points", pts);
  $("netKv").innerHTML = [
    ["المودم", mm.model ?? "—"],
    ["التسجيل", mm.reg ?? "—"],
    ["الشبكة", mm.op ?? "—"],
    ["حالة البيانات", mm.net_state ?? "—"],
    ["إشارة mm", (mm.sig ?? 0) + "%"],
  ].map(([k, v]) => `<li><b>${esc(k)}</b><span>${esc(v)}</span></li>`).join("");
  if (mm.rx != null) {
    $("tRx").textContent = fmtBytes(mm.rx);
    $("tTx").textContent = fmtBytes(mm.tx ?? 0);
    if (prev.rx && mm.rx > prev.rx) $("trafficBox").classList.add("live");
    else $("trafficBox").classList.remove("live");
  }
}

let unreadTotal = 0;
function smsCounters(d) {
  $("smsPill").innerHTML = `${I("simcard", "i mini")} عدد Archived ${d.archived} · الجديد ${d.unread}`;
  unreadTotal = d.unread || 0;
  const b = $("tabSmsBubble");
  b.textContent = unreadTotal;
  b.classList.toggle("on", unreadTotal > 0);
}

/* ================= المودمات ================= */
const USSD_PRESETS = {
  vodafone: [
    ["الرصيد", "*868*1#"], ["رقمي", "*878#"], ["الفليكس", "*880#"],
    ["استهلاك", "*60#"], ["انترنت", "*2000#"], ["فودافون كاش", "*9#"],
    ["سلفني", "*3#"], ["كل الخدمات", "*999#"],
  ],
  etisalat: [
    ["الرصيد", "*888#"], ["رقمي", "*947#"], ["باقات النت", "*566#"],
    ["استهلاك النت", "*558*5#"], ["دقائق", "*558*1#"], ["استهلاك كلي", "*852#"],
    ["اتصالات كاش", "*777#"], ["سلفني", "*911#"], ["عروض حكاية", "*3333#"],
  ],
};
let MODS = {};

function renderUssdPresets() {
  const box = $("ussdPresets");
  if (!box) return;
  const key = MODS[String(curModem)]?.carrier?.key;
  const list = USSD_PRESETS[key];
  if (!list) { box.innerHTML = ""; return; }
  box.innerHTML = list.map(([t, c]) =>
    `<button class="uchip" data-code="${escAttr(c)}">${esc(t)} <b>${esc(c)}</b></button>`).join("");
  box.querySelectorAll(".uchip").forEach((b) => {
    b.onclick = () => { $("uDial").value = b.dataset.code; showTab("ussd"); ussd(); };
  });
}

function renderUssdGuide() {
  const box = $("ussdGuide");
  if (!box) return;
  const key = MODS[String(curModem)]?.carrier?.key;
  const list = USSD_PRESETS[key] || [];
  box.innerHTML = list.map(([t, c]) =>
    `<li><b>${esc(c)}</b><span>${esc(t)}</span></li>`).join("") || '<li><b>—</b><span>مفيش دليل للشبكة دي</span></li>';
}

async function renderModems() {
  try {
    const d = await api("/api/modems");
    const mods = d.modems || [];
    MODS = {};
    mods.forEach((m) => {
      MODS[String(m.id)] = m;
      m.label = (m.label || "مودم " + m.id) + (m.sim ? "" : " — من غير شريحة");
    });
    const bar = $("modemBar");
    bar.innerHTML = mods.map((m) =>
      `<button class="seg modem" data-mi="${m.id}">${I("simcard", "i mini")} ${esc(m.label)}${m.carrier?.label && m.carrier.key !== "other" ? ` <span class="net-dot net-${esc(m.carrier.key)}" title="${escAttr(m.carrier.label)}"></span>` : ""}</button>`).join("");
    bar.querySelectorAll(".modem").forEach((b) => {
      b.onclick = () => switchModem(b.dataset.mi);
    });
    if (curModem == null) {
      const withSim = mods.find((m) => m.sim);
      curModem = (withSim || mods[0] || {}).id || null;
    }
    bar.querySelectorAll(".modem").forEach((b) => b.classList.toggle("on", b.dataset.mi === String(curModem)));
    const cm = mods.find((m) => String(m.id) === String(curModem));
    $("brandSub").textContent = (cm?.label || "") + (cm?.carrier?.key !== "other" && cm?.carrier?.label ? " · شريحة " + cm.carrier.label : "");
    renderUssdPresets();
    renderUssdGuide();
  } catch (e) { console.error("renderModems error:", e); }
}
function switchModem(mi) {
  if (String(curModem) === String(mi)) return;
  curModem = mi;
  renderModems();
  openSSE();
  loadInbox(curFolder);
  refreshStatus(true);
  renderCallLog();
}

async function refreshStatus(full) {
  try {
    const d = await api("/api/status");
    if (d.modem_found === false) return;
    renderMerged(d);
  } catch (e) { console.error("renderModems error:", e); }
}
function renderMerged(d) {
  lastMm = {
    ...lastMm,
    model: d.model, reg: d.registration, op: d.operator || lastMm.op,
    sig: d.signal?.percent ?? lastMm.sig, tech: d.tech, state: d.state,
    net_state: d.packet_state, rx: d.bytes_rx, tx: d.bytes_tx,
  };
  renderLive(lastMm);
}

/* ================= الرسايل (من القاعدة على اللاب) ================= */
let lastInboxMap = {};
async function loadInbox(folder) {
  curFolder = folder;
  ["segAll", "segUnread"].forEach((id, i) => $(id).classList.toggle("on", i === folder));
  const box = $("inbox");
  box.innerHTML = '<div class="empty"><span class="spin"></span> تحميل من ذاكرة اللاب…</div>';
  lastInboxMap = {};
  const d = await api(`/api/sms?f=${folder === 1 ? "1" : ""}`);
  if (!d.ok) { box.innerHTML = `<div class="empty">خطأ: ${esc(d.error || "")}</div>`; return; }
  smsCounters({archived: d.archived, unread: (d.list || []).filter((m) => m.state !== "Read").length});
  const list = d.list || [];
  if (!list.length) {
    box.innerHTML = `<div class="empty">${folder === 1 ? "مفيش رسايل جديدة — الشريحة فاضية ودائماً بتستقبله" : "القاعدة فاضية لسه — الرسايل الجديدة هتظهر هنا تلقائياً بعد ثواني"}</div>`;
    return;
  }
  box.innerHTML = "";
  const frag = document.createDocumentFragment();
  list.forEach((m) => {
    lastInboxMap[m.id] = m;
    const el = document.createElement("div");
    el.className = "msg" + (m.state !== "Read" ? " unread" : "");
    const av = (m.num || "?").replace(/[^0-9a-zA-Z]/g, "").slice(-2) || "؟";
    el.innerHTML = `
      <div class="av">${esc(av)}</div>
      <div class="body">
        <div class="hd"><span>${m.state !== "Read" ? `<span class="chip mid mini">جديد</span> ` : ""}<span class="who">${esc(m.num)}</span></span>
        <span class="dt">${fmtDt(m.dt)}</span></div>
        <div class="tx">${esc(m.text || "(رسالة فاضية / وسائط)")}</div>
        <div class="acts">
          <button class="btn small ok" data-act="reply">رد</button>
          <button class="btn small warn" data-act="del">حذف من اللاب</button>
        </div>
      </div>`;
    // من غير onclick attr — أي استثمار من محتوى SMS ماتنفذش كجافاسكربت
    el.querySelector('[data-act="reply"]').onclick = () => replyNum(m.num);
    el.querySelector('[data-act="del"]').onclick = () => delMsg(m.id);
    el.onclick = (e) => {
      if (e.target.closest("button")) return;
      if (lastInboxMap[m.id] && lastInboxMap[m.id].state !== "Read") {
        api("/api/sms/seen", {ids: [m.id]}).then(() => { el.classList.remove("unread"); el.querySelector(".chip")?.remove(); });
      }
    };
    frag.appendChild(el);
  });
  box.appendChild(frag);
  if (folder === 1) setTimeout(() => api("/api/sms/seen", {ids: list.map((m) => m.id)}).then(() => smsCounters({archived: d.archived, unread: 0})), 1500);
}
function replyNum(num) {
  showTab("sms");
  $("sNum").value = num;
  $("sTxt").focus();
}
async function delMsg(id) {
  const m = lastInboxMap[id];
  if (!m) return;
  if (m.locations?.length) {
    const r = await api("/api/sms/delete", {locations: m.locations});
    if (r.ok) { toast("اتحذفت من الشريحة", "ok"); loadInbox(curFolder); }
    else toast(r.error || "فشل الحذف", "bad");
    return;
  }
  const r = await fetch(new URL(`/api/sms/delete-db?ids=${id}`, location.origin).href, {method: "POST", headers: AUTH_HDR ? {Authorization: AUTH_HDR} : {}});
  const j = await r.json().catch(() => ({}));
  if (j.ok) { toast("اتحذفت من ذاكرة اللاب", "ok"); loadInbox(curFolder); }
  else toast(j.error || "فشل الحذف", "bad");
}

/* ================= إرسال رسالة ================= */
function cnt() {
  const t = $("sTxt").value;
  const per = t.length <= 70 ? 70 : 67;
  const parts = Math.max(1, Math.ceil(t.length / per));
  $("segCount").textContent = `${t.length} حرف · ${parts} جزء${parts > 1 ? "ات" : ""}`;
}
async function sendSms() {
  const btn = $("btnSend");
  busy(btn, true, "اترمي…");
  try {
    const d = await api("/api/sms/send", {to: $("sNum").value.trim(), text: $("sTxt").value});
    if (d.ok) { $("sTxt").value = ""; cnt(); toast("اترمت الرسالة", "ok"); loadInbox(curFolder); }
    else toast("فشل: " + (d.error || ""), "bad");
  } catch (e) { toast("مشكلة شوية — جرب تاني", "bad"); }
  busy(btn, false);
}

/* ================= USSD + قوائم تفاعلية =================
   الشبكة مش بتحتفظ بالجلسة مفتوحة بين الأوامر الخام — الحل:
   بنمسك الكود الأصلي (مثلاً *9#) ومسار الاختيارات، وكل رد نكمله
   بالترميز المضمن زي: *9*1# ثم *9*1*2# وهكذا. */
let ussdBase = "";
let ussdPath = [];

function ussdPathCode() {
  const root = ussdBase.replace(/#$/, "");
  return ussdPath.length ? root + "*" + ussdPath.join("*") + "#" : ussdBase;
}

async function ussdChoose(k) {
  if (!ussdBase) { await ussd(k); return; }
  if (k === "00" && ussdPath.length) ussdPath.pop();
  else ussdPath.push(k);
  await ussd(ussdPathCode(), true);
}

async function ussd(codeIn, chain = false) {
  const code = (codeIn ?? $("uDial").value).trim();
  if (!code) { toast("اكتب كود الأول", "bad"); return; }
  $("uDial").value = code;
  showTab("ussd");
  // بنسلك مش بنصفي الجلسة — بس كتابة كود جديد يدويًا بتبدأ من الصفر
  if (!chain && (code.startsWith("*") || code.startsWith("#"))) { ussdBase = code; ussdPath = []; }
  const btn = $("btnUssd");
  busy(btn, true, "بسأل…");
  try {
    const d = await api("/api/ussd", {code});
    const text = d.reply || d.error || "";
    if (d.ok) {
      // الجلسة تفضل مفتوحة بعد الرد النهائي — عشان خطوات الإدخال (زي الرقم السري) تكمل بالسلسلة
      $("ussdSession").classList.toggle("hid", !(d.reply || d.kind === "menu"));
      if (d.kind === "menu") {
        $("ussdText").textContent = text;
        $("ussdOpt").innerHTML = (d.options || []).map((o) =>
          `<button class="uopt" data-k="${escAttr(o.k)}">${esc(o.k)}. ${esc(o.label)}</button>`).join("");
        $("ussdOpt").querySelectorAll(".uopt").forEach((b) => {
          b.onclick = () => ussdChoose(b.dataset.k);
        });
      } else {
        $("ussdOpt").innerHTML = "";
        $("ussdText").textContent = text || "(رد فاضي من الشبكة)";
      }
      $("ussdLog").prepend(ussdItem(code, text || "(رد فاضي من الشبكة)"));
    } else {
      $("ussdSession").classList.add("hid");
      $("ussdLog").prepend(ussdItem(code, "✗ " + text, true));
    }
  } catch (e) { toast("فشل الاستعلام", "bad"); }
  busy(btn, false);
}
function ussdItem(code, text, bad) {
  const el = document.createElement("div");
  el.className = "ussd-item" + (bad ? " bad" : "");
  el.innerHTML = `<b>${esc(code)}</b><pre>${esc(text)}</pre>`;
  return el;
}
async function ussdReply() {
  const v = $("uDialReply").value.trim();
  if (!v) return;
  $("uDialReply").value = "";
  if (ussdBase && !$("ussdSession").classList.contains("hid")) await ussdChoose(v);
  else await ussd(v);
}
async function ussdCancel() {
  await api("/api/ussd/cancel", {});
  ussdBase = ""; ussdPath = [];
  $("ussdSession").classList.add("hid");
  toast("أنهيت الجلسة", "ok");
}

/* ================= البيانات ================= */
async function dataOn() {
  const btn = $("btnDataOn");
  busy(btn, true, "بتوصّل…");
  try {
    const d = await api("/api/data/connect", {apn: $("apn").value.trim()});
    const m = $("dataMsg");
    m.classList.remove("hid");
    m.textContent = d.ok ? "النت مشتغل (من رصيد الشريحة)" : "فشل: " + (d.raw || d.error || "").slice(0, 180);
    m.className = "mini-out " + (d.ok ? "good" : "bad");
  } catch (e) { console.error("renderModems error:", e); }
  busy(btn, false);
}
async function dataOff() {
  const btn = $("btnDataOff");
  busy(btn, true, "بتفصل…");
  try {
    const d = await api("/api/data/disconnect", {});
    const m = $("dataMsg");
    m.classList.remove("hid");
    m.textContent = "اتفصل النت";
    m.className = "mini-out";
  } catch (e) { console.error("renderModems error:", e); }
  busy(btn, false);
}

/* ================= المكالمات ================= */
let audioOpen = false;
let inCall = false;          // المكالمة شغالة ( ringing/outgoing/connected )
let timerH = null;

function renderCall(c) {
  $("callBox").dataset.call = c.state;
  const ringingIn = c.state === "ringing";
  const connected = c.state === "connected";
  const busySt = ["ringing", "outgoing", "connected"].includes(c.state);
  // انقل المستخدم تلقائيًا لصفحة المكالمات أول ما مكالمة نشطة تظهر
  if (busySt && $("tab-calls").hidden) showTab("calls");
  // شاشة رنة كاملة الشاشة زي التليفون
  const ri = $("ringUI");
  if (ringingIn) {
    $("rdNum").textContent = c.num || "رقم مخفي";
    ri.classList.remove("hid");
  } else ri.classList.add("hid");
  $("callStateTxt").textContent =
    connected ? `شغالة — ${c.num || ""}` :
    ringingIn ? `رنة! من ${c.num || "رقم مخفي"}` :
    c.state === "outgoing" ? `برّن إلى ${c.num || ""}…` :
    c.state === "unused" ? "مافيش قناة صوت هنا — الرن هيروح لشريحة e& تلقائيًا" : "جاهز للمكالمات";
  $("btnAnswer").disabled = !ringingIn;
  $("btnHangup").disabled = !busySt;
  $("btnDial").disabled = inCall;
  $("btnMute").style.display = connected ? "" : "none";
  $("callHelp").style.display = connected ? "" : "none";
  inCall = busySt;

  const tm = $("callTimer");
  if (connected && c.start) {
    tm.classList.remove("hid");
    if (!timerH) timerH = setInterval(() => {
      const st = lastCallStart || 0;
      $("callTimer").querySelector("b").textContent = fmtDur(Math.max(0, Math.floor(Date.now() / 1000) - st));
    }, 1000);
  } else {
    tm.classList.add("hid");
    if (timerH) { clearInterval(timerH); timerH = null; }
  }
  lastCallStart = c.start || 0;

  // صوت الرنين (البرّن) بيجي من الشبكة على قناة الصوت — نفتح الدفق مع outgoing كذلك
  const voiceActive = connected || c.state === "outgoing";
  if (voiceActive && c.supported) startCallAudio();
  if (!voiceActive && audioOpen) stopCallAudio();
  if (ringingIn) ding();
}
let lastCallStart = 0;

function ding() {
  try {
    const ctx = new AudioContext();
    const o = ctx.createOscillator(), g = ctx.createGain();
    o.frequency.value = 620; g.gain.value = 0.06;
    o.connect(g).connect(ctx.destination);
    o.start(); o.stop(ctx.currentTime + 0.25);
    setTimeout(() => ctx.close(), 600);
  } catch (e) { console.error("renderModems error:", e); }
}
async function startCallAudio() {
  if (audioOpen) return;
  audioOpen = true;
  const a = $("callAudio");
  a.src = new URL(`/api/call/audio?modem=${curModem}&t=${Date.now()}`, location.origin).href;
  a.play().catch(() => {});
  await startMic();
}
function stopCallAudio() {
  audioOpen = false;
  const a = $("callAudio");
  a.pause(); a.removeAttribute("src"); a.load();
  $("btnMute").classList.remove("on");
  stopMic();
}
async function startMic() {
  if (micSending) return;
  try {
    micStream = await navigator.mediaDevices.getUserMedia({
      audio: {echoCancellation: true, noiseSuppression: true, autoGainControl: true, sampleRate: 8000}});
  } catch (e) { toast("الميك مش مسموح — استخدم أيقونة المكبر على المتصفح", "bad"); return; }
  micCtx = new AudioContext({sampleRate: 8000});
  const src = micCtx.createMediaStreamSource(micStream);
  const proc = micCtx.createScriptProcessor(800, 1, 1);
  let bufAcc = [];
  proc.onaudioprocess = (e) => {
    if (!audioOpen) return;
    const f = e.inputBuffer.getChannelData(0);
    bufAcc.push(new Float32Array(f));
    const total = bufAcc.reduce((s, x) => s + x.length, 0);
    if (total < 1600) return;
    const all = new Float32Array(total);
    let off = 0;
    bufAcc.forEach((b) => { all.set(b, off); off += b.length; });
    bufAcc = [];
    if ($("btnMute").classList.contains("on")) return;
    const pcm = new Int16Array(all.length);
    for (let i = 0; i < all.length; i++) pcm[i] = Math.max(-32768, Math.min(32767, all[i] * 32767));
    fetch(new URL(`/api/call/mic?modem=${curModem}`, location.origin).href,
      {method: "POST", headers: AUTH_HDR ? {Authorization: AUTH_HDR, "Content-Type": "application/octet-stream"} : {"Content-Type": "application/octet-stream"}, body: pcm.buffer}).catch(() => {});
  };
  src.connect(proc); proc.connect(micCtx.destination);
  micSending = true;
}
function stopMic() {
  if (micStream) micStream.getTracks().forEach((t) => t.stop());
  if (micCtx) micCtx.close();
  micStream = null; micCtx = null; micSending = false;
}
async function dialCall() {
  const num = $("callNum").value.replace(/[^0-9+]/g, "");
  if (!num) { toast("اكتب رقم الأول", "bad"); return; }
  // السيرفر نفسه بيحوّل للمودم الصوتي (e&) لو المودم المختار data-only
  const d = await api("/api/call/dial", {number: num}).catch(() => ({ok: false, error: "فشل"}));
  toast(d.ok ? "برّن بالفلاشة من شريحة e&" : "فشل: " + (d.error || ""), d.ok ? "ok" : "bad");
  renderCallLog();
}
async function answerCall() {
  const d = await api("/api/call/answer").catch(() => ({ok: false, error: "فشل"}));
  toast(d.ok ? "اتقبلت المكالمة" : "فشل: " + (d.error || ""), d.ok ? "ok" : "bad");
}
async function hangupCall() {
  const d = await api("/api/call/hangup").catch(() => ({ok: false, error: "فشل"}));
  toast(d.ok ? "أنهيت المكالمة" : "فشل: " + (d.error || ""), d.ok ? "ok" : "bad");
  stopCallAudio();
  renderCallLog();
}

/* كيباد — أرقام للمكالمة وDTMF أثناء الاتصال */
function playKey() {
  try {
    const ctx = new AudioContext();
    const o = ctx.createOscillator(), g = ctx.createGain();
    o.frequency.value = 720; g.gain.value = 0.05;
    o.connect(g).connect(ctx.destination);
    o.start(); o.stop(ctx.currentTime + 0.09);
    setTimeout(() => ctx.close(), 400);
  } catch (e) { console.error("renderModems error:", e); }
}
async function keyPress(d) {
  playKey();
  if ($("callBox").dataset.call === "connected") {
    const r = await api("/api/call/dtmf", {digit: d}).catch(() => ({ok: false}));
    if (!r.ok) toast("ماقدرش أبععت " + d, "bad");
    return;
  }
  $("callNum").value += d;
}
function dialBack() {
  $("callNum").value = $("callNum").value.slice(0, -1);
}

async function renderCallLog() {
  try {
    const d = await api("/api/call/log");
    $("callLog").innerHTML = (d.list || []).slice(0, 15).map((c) => {
      const missed = c.kind === "missed";
      const icon = missed ? "missed" : c.dir === "in" ? "phone-in" : "phone-out";
      let dur = "";
      const mDur = String(c.kind || "").match(/^ended:(\d+)$/);
      if (mDur) dur = ` · ${fmtDur(parseInt(mDur[1], 10))}`;
      const cls = missed ? "bad" : c.dir;
      return `<div class="callitem ${cls}">${I(icon, "i mini")}<b>${esc(c.num)}</b><span>${missed ? "فائتة" : c.dir === "in" ? "واردة" : "صادرة"} · ${fmtDt(new Date(c.ts * 1000).toISOString().slice(0, 19).replace("T", " "))}${dur}</span></div>`;
    }).join("") || '<div class="empty">لسه مفيش مكالمات — الرن وهتسجل هنا</div>';
  } catch (e) { console.error("renderModems error:", e); }
}

/* ================= init ================= */
async function loadNetworks() {
  try {
    const d = await api("/api/networks");
    const box = $("netList");
    if (!box || !d.ok) return;
    box.innerHTML = "";
    (d.list || []).forEach((n) => {
      const c = n.carrier || {};
      const dot = c.key && c.key !== "other" ? `<span class="net-dot net-${esc(c.key)}"></span>` : "";
      const sig = n.sig ?? 0;
      const el = document.createElement("div");
      el.className = "netitem" + (String(n.id) === String(curModem) ? " cur" : "");
      el.innerHTML = `
        <div class="ni-hd">${dot}<b>${esc(c.label || n.label || "شبكة")}</b>
          <span class="msisdn" title="رقم الشريحة">${esc(n.msisdn || "الرقم غير معروف")}</span></div>
        <div class="ni-bar"><span style="width:${sig}%"></span></div>
        <div class="ni-kv"><span>إشارة ${sig}%</span><span>${esc(n.state || "—")}</span><span>${esc(n.tech || "—")}</span><span>${esc(n.op || "—")}</span><span>${esc(n.reg || "—")}</span></div>
        <div class="acts"><button class="btn small ok" data-mi="${escAttr(n.id)}">انتقل للمودم ده</button></div>`;
      el.querySelector("[data-mi]").onclick = () => switchModem(String(n.id));
      box.appendChild(el);
    });
  } catch (e) { console.error("renderModems error:", e); }
}

document.getElementById("segUnread").onclick = () => loadInbox(1);
document.getElementById("segAll").onclick = () => loadInbox(0);
document.getElementById("btnUssd").onclick = () => ussd();
document.getElementById("btnUssdReply").onclick = ussdReply;
document.getElementById("btnUssdCancel").onclick = ussdCancel;
document.getElementById("btnNetRefresh").onclick = loadNetworks;
$("btnDial").onclick = dialCall;
$("btnAnswer").onclick = answerCall;
$("btnHangup").onclick = hangupCall;
$("btnSend").onclick = () => sendSms();
$("btnBackspace").onclick = () => dialBack();
$("btnDataOn").onclick = () => dataOn();
$("btnDataOff").onclick = () => dataOff();
document.querySelectorAll("#tabBar .tab").forEach((t) => { t.onclick = () => showTab(t.dataset.tab); });
$("rdAccept").onclick = () => { answerCall(); };
$("rdReject").onclick = () => { hangupCall(); };
$("btnMute").onclick = () => $("btnMute").classList.toggle("on");
$("btnRefreshInbox").onclick = () => loadInbox(curFolder);
$("sTxt").addEventListener("input", cnt);
$("uDial").addEventListener("keydown", (e) => { if (e.key === "Enter") ussd(); });
$("callNum").addEventListener("keydown", (e) => { if (e.key === "Enter") dialCall(); });
$("keypad").querySelectorAll("button").forEach((b) => {
  b.addEventListener("click", () => keyPress(b.dataset.d));
});
if (location.protocol !== "https:") {
  const h = document.createElement("p");
  h.className = "muted small";
  h.innerHTML = "لصوت المكالمة (تسمع وتتسمع) لازم تفتح <b>https://192.168.0.100:8391</b> وتقبل الشهادة — http من غير ميك.";
  $("callHelp").before(h);
}
document.body.classList.add("booted");
renderModems().then(() => {
  openSSE();
  refreshStatus(true);
  loadInbox(0);
  loadNetworks();
  renderCallLog();
  const t = new URLSearchParams(location.search).get("tab");
  if (t && ["home", "sms", "calls", "ussd", "consumption"].includes(t)) showTab(t);
});
/* SSE هو المصدر الرئيسي للتحديث الحي — الاستقصاء هنا فاصل أمان أطول.
   وطلب الشبكات كل 60ث فقط، ومواقف في التابات المخفية عشان مامليش السريال طوابير. */
setInterval(() => { if (!document.hidden) refreshStatus(true); }, 90000);
setInterval(() => { if (!document.hidden) loadNetworks(); }, 60000);
document.addEventListener("visibilitychange", () => { if (!document.hidden) { refreshStatus(true); loadNetworks(); } });
if (QA) { setInterval(() => refreshStatus(true), 1500); setInterval(() => loadInbox(curFolder), 3000); }


/* ================= باقات واستهلاك شريحة الراوتر ================= */
let csData = null;
let csTicker = null;

async function loadConsumption(refresh=false) {
  const btn = $("btnRefreshConsumption");
  if (btn && refresh) {
    btn.disabled = true;
    btn.innerHTML = "<svg class=\"i mini\" style=\"animation:spin 1s linear infinite\"><use href=\"#i-refresh\"/></svg> جاري الفحص…";
  }
  const url = refresh ? "/api/consumption/refresh" : "/api/consumption";
  const method = refresh ? "POST" : "GET";
  try {
    const res = await fetch(url, { method, headers: { "Content-Type": "application/json" } });
    if (!res.ok) throw new Error("HTTP " + res.status);
    const data = await res.json();
    if (data.ok) {
      csData = data;
      renderConsumption();
      if (refresh) toast("تم تحديث الاستهلاك بنجاح!");
    } else {
      toast(data.error || "حدث خطأ أثناء فحص الباقات");
    }
  } catch (err) {
    toast("تعذر جلب بيانات الاستهلاك: " + err.message);
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.innerHTML = "<svg class=\"i\"><use href=\"#i-refresh\"/></svg> تحديث الاستهلاك";
    }
  }
}

function renderConsumption() {
  if (!csData) return;
  if ($("csLine")) $("csLine").textContent = csData.line || "—";
  if ($("csRouterIp")) $("csRouterIp").textContent = (csData.router_status && csData.router_status.ip) || "--";
  if ($("csWalletBal")) $("csWalletBal").textContent = (csData.wallet_balance !== undefined ? csData.wallet_balance.toFixed(2) : "22.50") + " ج.م";
  if ($("csLastSync")) $("csLastSync").textContent = csData.last_sync || "الآن";

  const rSta = $("csRouterStatus");
  if (rSta) {
    const isConn = csData.router_status && csData.router_status.connected;
    rSta.className = "chip mini " + (isConn ? "hi" : "bad");
    rSta.textContent = isConn ? "متصل 4G" : "غير متصل";
  }

  const container = $("consumptionCardsList");
  if (!container) return;

  const cards = csData.cards || [];
  if (!cards.length) {
    container.innerHTML = "<div class=\"empty\">لا توجد كروت أو باقات مسجلة حالياً</div>";
    return;
  }

  let html = "";
  cards.forEach(c => {
    const color = c.color || "#38bdf8";
    const appsList = (c.supported || []).map(a => `<span class="app-tag">${a}</span>`).join("");
    html += `
      <div class="card-carditem" style="--card-color:${color}">
        <div class="card-top">
          <div class="card-title-group">
            <h3>${c.name}</h3>
            <p>تاريخ الشحن: ${c.charged_at} · الصلاحية: ${c.validity_days} أيام</p>
          </div>
          <span class="card-badge" style="color:${color}">${c.badge}</span>
        </div>

        <div class="meter-box">
          <div class="meter-head">
            <span>الرصيد المتاح: <b>${c.remaining_units} ${c.unit}</b> <small style="opacity:0.75; font-size:11px;">(مستهلك: ${c.used_units} من ${c.total_units})</small></span>
            <span>متبقي: <b>${c.percent_remaining}%</b></span>
          </div>
          <div class="meter-bar-bg">
            <div class="meter-bar-fill" style="width:${c.percent_remaining}%"></div>
          </div>
        </div>

        <div class="timer-box">
          <div class="timer-lbl">
            <span>⏳ المؤقت التنازلي لانتهاء الصلاحية</span>
            <span class="muted small">ينتهي: ${c.expires_at}</span>
          </div>
          <div class="timer-digits" id="digits-${c.id}">
            <div class="timer-unit-block">
              <span class="timer-num" id="d-d-${c.id}">${String(c.remaining_days || 0).padStart(2, "0")}</span>
              <span class="timer-txt">يوم</span>
            </div>
            <span class="timer-sep">:</span>
            <div class="timer-unit-block">
              <span class="timer-num" id="d-h-${c.id}">${String(c.remaining_hours || 0).padStart(2, "0")}</span>
              <span class="timer-txt">ساعة</span>
            </div>
            <span class="timer-sep">:</span>
            <div class="timer-unit-block">
              <span class="timer-num" id="d-m-${c.id}">${String(c.remaining_minutes || 0).padStart(2, "0")}</span>
              <span class="timer-txt">دقيقة</span>
            </div>
            <span class="timer-sep">:</span>
            <div class="timer-unit-block">
              <span class="timer-num" id="d-s-${c.id}">${String((c.remaining_seconds || 0) % 60).padStart(2, "0")}</span>
              <span class="timer-txt">ثانية</span>
            </div>
          </div>
        </div>

        <div class="card-apps">
          ${appsList}
        </div>
      </div>
    `;
  });

  container.innerHTML = html;

  if (!csTicker) {
    csTicker = setInterval(tickConsumptionTimers, 1000);
  }
}

function tickConsumptionTimers() {
  if (!csData || !csData.cards) return;
  csData.cards.forEach(c => {
    if (c.remaining_seconds > 0) c.remaining_seconds--;
    const d = Math.floor(c.remaining_seconds / 86400);
    const h = Math.floor((c.remaining_seconds % 86400) / 3600);
    const m = Math.floor((c.remaining_seconds % 3600) / 60);
    const s = c.remaining_seconds % 60;
    
    const elD = $("d-d-" + c.id);
    const elH = $("d-h-" + c.id);
    const elM = $("d-m-" + c.id);
    const elS = $("d-s-" + c.id);
    if (elD) elD.textContent = String(d).padStart(2, "0");
    if (elH) elH.textContent = String(h).padStart(2, "0");
    if (elM) elM.textContent = String(m).padStart(2, "0");
    if (elS) elS.textContent = String(s).padStart(2, "0");
  });
}

async function quickRecharge(type) {
  const names = {
    video: "كارت دقائق فيديو (360 دقيقة - 30 ج - يوتيوب وشاهد)",
    social: "كارت دقائق سوشيال (360 دقيقة - 30 ج - فيسبوك وواتساب)",
    megabytes: "كارت ميجابايتس (750 ميجا - 30 ج لجميع المواقع)"
  };
  const typeName = names[type] || "كارت فكة 30 ج";
  if (!confirm("هل أنت متأكد من شحن " + typeName + " الآن وخصم 30 جنيه من محفظة اتصالات كاش؟")) return;
  
  toast("جاري إرسال طلب الشحن عبر الراوتر…");
  try {
    const res = await fetch("/api/consumption/recharge", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ type })
    });
    const d = await res.json();
    if (d.ok) {
      toast("تم شحن وتفعيل الكارت بنجاح!");
      loadConsumption();
    } else {
      toast("فشل الشحن: " + ((d.result && d.result.error) || "خطأ غير متوقع"));
    }
  } catch (e) {
    toast("خطأ: " + e.message);
  }
}

setTimeout(() => {
  if ($("btnRefreshConsumption")) $("btnRefreshConsumption").onclick = () => loadConsumption(true);
  if ($("btnQuickRechargeVideo")) $("btnQuickRechargeVideo").onclick = () => quickRecharge("video");
  if ($("btnQuickRechargeSocial")) $("btnQuickRechargeSocial").onclick = () => quickRecharge("social");
  if ($("btnQuickRechargeMega")) $("btnQuickRechargeMega").onclick = () => quickRecharge("megabytes");
  if ($("btnQuickQueryWallet")) $("btnQuickQueryWallet").onclick = () => loadConsumption(true);
}, 600);
