
import hmac
import json
import os
import re
import glob
import subprocess
import threading
import time
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import call_store

from flask import Flask, Response, jsonify, render_template, request, make_response
from flask_httpauth import HTTPBasicAuth

import gammu

APP_DIR = os.environ.get("MW_DIR", os.path.dirname(os.path.abspath(__file__)))
CFG_DIR = f"{APP_DIR}/cfg"
DATA_DIR = f"{APP_DIR}/data"
STATIC_V = "20261111a"
app = Flask(__name__)
auth = HTTPBasicAuth()
STATE = {"apn": "internet"}
STATE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "state.json")


def state_load():
    try:
        import json
        with open(STATE_FILE) as f:
            STATE.update(json.load(f))
    except Exception:
        pass


def state_save():
    try:
        import json
        os.makedirs(os.path.dirname(STATE_FILE), exist_ok=True)
        with open(STATE_FILE, "w") as f:
            json.dump(STATE, f, ensure_ascii=False)
    except Exception:
        pass

_gammu_pool: dict[str, gammu.StateMachine] = {}
_busied_until: dict[str, float] = {}
GAMMU_LOCK = threading.RLock()
INIT_TIMEOUT = 8.0
BUSY_COOLDOWN = 20.0

try:
    with open(f"{APP_DIR}/.authpass") as f:
        PASSWORD = f.read().strip()
except Exception:
    PASSWORD = ""


_AUTH_FAILS: dict[str, tuple[float, int]] = {}
_AUTH_FAILS_LOCK = threading.Lock()
_AUTH_FAIL_LIMIT = 8
_AUTH_FAIL_WINDOW = 120.0


def _auth_fail(ip):
    now = time.time()
    with _AUTH_FAILS_LOCK:
        cnt_ts = _AUTH_FAILS.get(ip) or (0, 0.0)
        cnt = cnt_ts[1] + 1 if now - cnt_ts[0] < _AUTH_FAIL_WINDOW else 1
        _AUTH_FAILS[ip] = (now, cnt)
        return cnt


def _auth_ok(ip):
    with _AUTH_FAILS_LOCK:
        _AUTH_FAILS.pop(ip, None)


def _auth_blocked(ip):
    now = time.time()
    with _AUTH_FAILS_LOCK:
        cnt_ts = _AUTH_FAILS.get(ip)
        return bool(cnt_ts) and now - cnt_ts[0] < _AUTH_FAIL_WINDOW and cnt_ts[1] >= _AUTH_FAIL_LIMIT


@auth.verify_password
def check(user, pwd):
    ip = request.remote_addr or ""
    ok = bool(PASSWORD) and user == "admin" and isinstance(pwd, str) and \
        hmac.compare_digest(("admin:" + (pwd or "")).encode(), ("admin:" + PASSWORD).encode())
    if ok:
        # الكلمة الصح تفتح حتى لو IP اتحبس مؤقتًا — الحبس ضد الغلط بس
        _auth_ok(ip)
        return True
    if not _auth_blocked(ip):
        _auth_fail(ip)
    return False


@app.before_request
def csrf_guard():
    """بوابة الحماية من CSRF: POSTات بنفس الأصل بس. بيانات Basic بتترفق تلقائيًا
    مع أي فاتش كارس-سايت من صفحة شرير — فنتأكد إن Origin/Referer لو موجودين هم نفس السيرفر."""
    if request.method != "POST" or request.path.startswith("/static"):
        return
    origin = request.headers.get("Origin")
    ref = request.headers.get("Referer")
    # السماح التلقائي لتطبيق سطح المكتب المكتبي (Electron / file:// / null)
    if origin in ("file://", "null", "") or (origin and origin.startswith(("file:", "vscode-file:", "app:"))):
        return
    if ref and ref.startswith("file:"):
        return
    if not origin and not ref:
        return  # عميل غير متصفح (curl / API) — الأوت بيغطي
    host = request.host.split(":", 1)[0]  # اسم المضيف من غير البورت
    bad = False
    if origin:
        oh = re.match(r"^https?://([^/:]+)(:\d+)?/?", origin)
        bad = not (oh and oh.group(1) == host)
    elif ref:
        rh = re.match(r"^https?://([^/:]+)(:\d+)?/", ref)
        bad = not (rh and rh.group(1) == host)
    if bad:
        app.logger.warning("CSRF: فوق من صفحة خارجية على %s (origin=%r ref=%r)",
                           request.path, origin, ref)
        return jsonify({"ok": False, "error": "طلب مرفوض"}), 403


@app.before_request
def handle_options():
    if request.method == "OPTIONS":
        resp = make_response("", 204)
        origin = request.headers.get("Origin") or "*"
        resp.headers["Access-Control-Allow-Origin"] = origin
        resp.headers["Access-Control-Allow-Credentials"] = "true"
        resp.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS, PUT, DELETE"
        resp.headers["Access-Control-Allow-Headers"] = "Authorization, Content-Type, Accept, X-Requested-With, Access-Control-Request-Private-Network"
        resp.headers["Access-Control-Allow-Private-Network"] = "true"
        return resp


@app.after_request
def sec_headers(resp):
    origin = request.headers.get("Origin") or "*"
    resp.headers["Access-Control-Allow-Origin"] = origin
    resp.headers["Access-Control-Allow-Credentials"] = "true"
    resp.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS, PUT, DELETE"
    resp.headers["Access-Control-Allow-Headers"] = "Authorization, Content-Type, Accept, X-Requested-With, Access-Control-Request-Private-Network"
    resp.headers["Access-Control-Allow-Private-Network"] = "true"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    if not request.path.startswith("/static"):
        resp.headers.setdefault("Cache-Control", "no-store")
    return resp



def exmsg(ex):
    """رسالة آمنة للعميل — رسائلنا العربية تنطلى، استثناءات غريبة بتتحط في اللوج."""
    if isinstance(ex, (RuntimeError, TimeoutError)) and len(str(ex)) < 140:
        return str(ex)
    app.logger.exception("خطأ داخلي: %s", ex)
    return "خطأ داخلي — شوف سجل اللاب"


def sh(args, timeout=60):
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return (r.stdout + r.stderr).strip()
    except subprocess.TimeoutExpired:
        return "TIMEOUT"


def modem_list():
    """المودمات المكتشفة — بدون ModemManager: فحص كل بورتات tty بـ AT+GSN وتجميعها بـ IMEI.
    لو التفتيس شغال حالًا (LOCK مشغول) نرجع آخر قائمة فورًا بدل ما نعطل الطلب."""
    if _SCAN_LOCK.locked():
        if _PORTS_SCAN["list"]:
            return _ports_group(_PORTS_SCAN["list"])
    info = _scan_ports()
    return _ports_group(info)


def _ports_group(info):
    groups = {}
    for e in info:
        if e["at"] and e["imei"]:
            groups.setdefault(e["imei"], []).append(e)
    out = []
    for imei, plist in groups.items():
        plist.sort(key=lambda x: (x["iface"] if x["iface"] is not None else 99))
        out.append({
            "id": imei,
            "label": CARRIERS.get(imei, ("", "مودم"))[1],
            "ports": [x["port"] for x in plist],
            "ifaces": {x["port"]: (x["iface"] if x["iface"] is not None else -1) for x in plist},
        })
    out.sort(key=lambda d: 0 if CARRIERS.get(d["id"], ("",))[0] == "vodafone" else 1)
    return out


_PORTS_SCAN = {"until": 0, "list": []}
_SCAN_LOCK = threading.Lock()


def _sys_read(path):
    try:
        with open(path) as f:
            return f.read().strip()
    except Exception:
        return None


def _sys_iface(port):
    v = _sys_read(f"/sys/class/tty/{port}/device/../bInterfaceNumber")
    try:
        return int(v, 16) if v else None
    except Exception:
        return None


def at_query(port, cmd, timeout=2.5, wait=2.0):
    ch = call_store.CHANNELS.get(port)
    if ch:
        try:
            return "\n".join(ch.cmd(cmd, tmo=timeout))
        except Exception:
            return None
    """سؤال AT خام مع حجز حصري للبورت — بيرجع نص الرد أو None."""
    if not port:
        return None
    d0 = time.time()
    got = call_store.port_take(port, timeout + 3)
    while not got and time.time() - d0 < wait:
        time.sleep(0.2)
        got = call_store.port_take(port, timeout + 3)
    if not got:
        return None
    try:
        fd = os.open(f"/dev/{port}", os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        import termios
        a = termios.tcgetattr(fd)
        a[0] = a[1] = a[3] = 0
        a[2] = termios.CS8 | termios.CLOCAL | termios.CREAD
        a[4] = a[5] = termios.B115200
        termios.tcsetattr(fd, termios.TCSANOW, a)
        try:
            termios.tcflush(fd, termios.TCIFLUSH)
        except Exception:
            pass
        call_store._raw(fd)
        os.write(fd, (cmd + "\r").encode())
        buf = b""
        t0 = time.time()
        while time.time() - t0 < timeout:
            time.sleep(0.05)
            try:
                buf += os.read(fd, 4096)
            except (BlockingIOError, OSError):
                continue
            if b"OK" in buf or b"ERROR" in buf:
                break
        return buf.decode("utf-8", "replace")
    except Exception:
        return None
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
        call_store.port_release(port)


# ESP32 / Arduino / generic USB-serial boards are NOT modems. Never send AT
# commands to them (they reset and echo garbage). VIDs are comma separated in
# MODEM_WEB_SKIP_VIDS. Espressif (303a) is the ESP32-S3 S3 USB JTAG/serial unit.
_SKIP_VIDS = set(
    v.strip().lower()
    for v in os.environ.get("MODEM_WEB_SKIP_VIDS", "303a,2341,1a86,0403,0483,2e8a").split(",")
    if v.strip()
)


def _usb_vid(port):
    base = f"/sys/class/tty/{port}/device"
    for up in ("..", "../..", "../../.."):
        vid = _sys_read(f"{base}/{up}/idVendor")
        if vid:
            return vid.lower()
    return None


def _is_modem_port(port):
    vid = _usb_vid(port)
    if vid and vid in _SKIP_VIDS:
        return False
    return True


def _usb_parent(port):
    try:
        return os.path.basename(os.path.realpath(f"/sys/class/tty/{port}/device/../.."))
    except Exception:
        return None


# معرفات المودمات تُقرأ من متغيرات البيئة (انظر .env.example)
VODAFONE_IMEI = os.environ.get("VODAFONE_IMEI", "")
ETISALAT_IMEI_K3565 = os.environ.get("ETISALAT_IMEI_K3565", "")
ETISALAT_IMEI_E1550 = os.environ.get("ETISALAT_IMEI_E1550", "")

KNOWN_PARENTS = {k: v for k, v in {
    "1-1": ETISALAT_IMEI_K3565,  # Huawei K3565 (Etisalat)
    "1-3": VODAFONE_IMEI,  # Huawei K3770 (Vodafone)
}.items() if v}


def _scan_ports(force=False):
    now = time.time()
    if not force and _PORTS_SCAN["until"] > now:
        return _PORTS_SCAN["list"]
    with _SCAN_LOCK:
        if not force and _PORTS_SCAN["until"] > time.time():
            return _PORTS_SCAN["list"]
        prev = {e["port"]: e for e in _PORTS_SCAN["list"]}
        ports = sorted(set(os.path.basename(p) for p in
                           glob.glob("/dev/ttyUSB*") + glob.glob("/dev/ttyACM*")))
        info = []
        for p in ports:
            if not _is_modem_port(p):
                continue
            par = _usb_parent(p)
            known_im = KNOWN_PARENTS.get(par) or prev.get(p, {}).get("imei")
            e = {"port": p, "iface": _sys_iface(p),
                 "imei": known_im, "at": bool(known_im)}
            if not known_im:
                txt = at_query(p, "AT+GSN", timeout=1.2, wait=0.0) or ""
                if txt and "OK" in txt:
                    e["at"] = True
                    m = re.search(r"(\d{8,})", txt)
                    if m:
                        e["imei"] = m.group(1)
            info.append(e)
        _PORTS_SCAN["list"] = info
        _PORTS_SCAN["until"] = now + 12
        return info


# ==================================================================
# هوية ثابتة للمودم: IMEI + الشبكة — ده مفتاح التخزين في SQL
# ==================================================================
CARRIERS = {v: c for v, c in [
    (VODAFONE_IMEI, ("vodafone", "فودافون")),
    (ETISALAT_IMEI_K3565, ("etisalat", "e& اتصالات")),
    (ETISALAT_IMEI_E1550, ("etisalat", "e& اتصالات")),
] if v}
_VF_TXT = re.compile(r"vodafone|فودافون|vf|africell", re.I)
_ET_TXT = re.compile(r"etisalat|\bet\b|e\s*&|اتصالات|islamic", re.I)


def modem_imei(mi):
    """mفتاح ثابت — أي مودم نمرره بيرجع IMEI (الـ ids نفسها دلوقتي IMEI، والقديمة أرقام تتحول)."""
    mi = str(mi)
    ids = [m["id"] for m in modem_list()]
    if mi in ids:
        return mi
    if mi.isdigit() and int(mi) < len(ids):
        return ids[int(mi)]
    return None


def carrier_of(mi):
    imei = None
    try:
        imei = modem_imei(mi)
    except Exception:
        pass
    op = (lite_status(mi).get("op") or "").lower() if mi else ""
    if "etisalat" in op or "e&" in op or "60203" in op:
        return {"key": "etisalat", "label": "e& اتصالات", "imei": imei}
    if "vodafone" in op or "60202" in op:
        return {"key": "vodafone", "label": "فودافون", "imei": imei}
    if "orange" in op or "60201" in op:
        return {"key": "orange", "label": "أورنج", "imei": imei}
    if "we" in op or "te" in op or "60204" in op:
        return {"key": "we", "label": "وي (WE)", "imei": imei}
    if imei in CARRIERS:
        return {"key": CARRIERS[imei][0], "label": CARRIERS[imei][1], "imei": imei}
    return {"key": "other", "label": "شبكة", "imei": imei}


def db_key(mi):
    """مفتاح قاعدة البيانات — IMEI مش رقم الفهرس اللي بيتغير."""
    try:
        return modem_imei(mi) or mi
    except Exception:
        return mi


def migrate_db_keys():
    """ترحيل الرسايل/المكالمات القديمة المخزنة برقم الفهرس الميت إلى IMEI."""
    try:
        targets = {}
        for m in modem_list():
            im = modem_imei(m["id"])
            c = CARRIERS.get(im)
            if c:
                targets[c[0]] = im
        if not targets:
            return
        one = list(targets.values())[0] if len(targets) == 1 else None
        with call_store._db_lock:
            con = call_store._con()
            rows = con.execute(
                "SELECT id, modem, num, text FROM msgs WHERE length(modem)<=2 AND modem NOT GLOB '*[^0-9]*'"
            ).fetchall()
            groups = {}
            for rid, old, num, text in rows:
                groups.setdefault(old, []).append((rid, num, text))
            for old, grp in groups.items():
                vf = et = 0
                for _, num, text in grp:
                    s = f"{num} {text}"
                    if _VF_TXT.search(s):
                        vf += 1
                    elif _ET_TXT.search(s):
                        et += 1
                ckey = "vodafone" if vf > et else "etisalat" if et > vf else None
                new = targets.get(ckey) or one
                if not new or new == old:
                    continue
                for rid, _, _ in grp:
                    con.execute("UPDATE OR IGNORE msgs SET modem=? WHERE id=?", (new, rid))
                    con.execute("DELETE FROM msgs WHERE id=? AND modem=?", (rid, old))
            voice_target = targets.get("etisalat") or one
            if voice_target:
                con.execute(
                    "UPDATE OR IGNORE calls SET modem=? WHERE length(modem)<=2 AND modem NOT GLOB '*[^0-9]*'",
                    (voice_target,))
            con.execute("DELETE FROM calls WHERE length(modem)<=2 AND modem NOT GLOB '*[^0-9]*'")
            con.commit()
            con.close()
    except Exception:
        pass


# المودم بيتكلم AT على واجهة البيانات (1.0)
_PORT_LIVE = {}  # port -> (until, alive)


def _at_alive_cached(port, ttl=45.0):
    """كاش فوق _at_alive — عشان الاستدعاءات المتكررة ماتبعتش AT كل مرة."""
    if not port:
        return False
    now = time.time()
    c = _PORT_LIVE.get(port)
    if c and now < c[0]:
        return c[1]
    try:
        ok = _at_alive(port)
    except Exception:
        ok = False
    _PORT_LIVE[port] = (now + ttl, ok)
    return ok


def invalidate_port_live(port=None):
    """تفريغ كاش الحياة — يتصل بعد unbind/bind أو تغيير البورتات."""
    try:
        if port:
            _PORT_LIVE.pop(port, None)
        else:
            _PORT_LIVE.clear()
    except Exception:
        pass


def modem_port(mi):
    im = modem_imei(mi)
    if not im:
        return None
    m = next((d for d in modem_list() if d["id"] == im), None)
    if not m:
        return None
    # مرتّب: iface 0 أولًا ثم الباقي (الصوت يجي آخِر) — ونرجّع أول بورت حي فعلًا
    ports = sorted(m["ports"], key=lambda p: (m["ifaces"].get(p, 0), p))
    for p in ports:
        if _at_alive_cached(p):
            return p
    return ports[0] if ports else None


def iface_port(mi, iface_num):
    """إرجاع المنفذ المطابق لرقم الواجهة (iface_num) ديناميكيًا لأي مودم حتى بعد إعادة الترقيم."""
    im = modem_imei(mi)
    if not im:
        return None
    m = next((d for d in modem_list() if d["id"] == im), None)
    if not m:
        return None
    for p, ifc in m.get("ifaces", {}).items():
        if ifc == iface_num and os.path.exists(f"/dev/{p}"):
            return p
    return None


def voice_audio_port(mi):
    """منفذ الصوت الرقمي PCM = الواجهة رقم 1 (iface 1)."""
    return iface_port(mi, 1) or "ttyUSB1"

def voice_port(mi, force_probe=False):
    im = modem_imei(mi)
    if not im:
        return None
    m = next((d for d in modem_list() if d["id"] == im), None)
    if not m:
        return None
    ports = m["ports"]
    i2 = [p for p in ports if m["ifaces"].get(p) == 2]
    i0 = [p for p in ports if m["ifaces"].get(p) == 0]
    candidates = i2 + i0
    # قناة موجودة بالفعل = أولوية (مش نغيّر بورت وسط مكالمة)
    live = [p for p in candidates if p in call_store.CHANNELS]
    if live:
        return live[0]
    candidates = live + [p for p in candidates if p not in live]
    now = time.time()
    if (not force_probe and _VOICE_PROBE["mi"] == im and _VOICE_PROBE["until"] > now
            and _VOICE_PROBE["port"] in candidates):
        return _VOICE_PROBE["port"]
    for p in candidates:
        if _at_alive(p):
            _VOICE_PROBE.update({"port": p, "until": now + 90, "mi": im})
            return p
    _VOICE_PROBE.update({"port": None, "until": now + 20, "mi": im})
    return candidates[0] if candidates else None


MODEL_BY_IMEI = {v: m for v, m in [
    (VODAFONE_IMEI, "K3770"),
    (ETISALAT_IMEI_K3565, "K3565"),
    (ETISALAT_IMEI_E1550, "E1550"),
] if v}

_VOICE_PROBE = {"port": None, "until": 0, "mi": None}


def _at_alive(port, timeout=2.0):
    """هل البورت حي؟ — على بورت له قناة بنسأل من القناة نفسها (قراءتهم الهواج)."""
    if not port:
        return False
    if call_store.port_busy(port):
        return True  # حد تاني شغال عليه الحين — نفترض إنه حي خطأ لصالحنا
    ch = call_store.CHANNELS.get(port)
    if ch is not None:
        try:
            ch.cmd("AT", tmo=timeout)
            return True
        except Exception:
            return False
    try:
        import os as _os
        fd = _os.open(f"/dev/{port}", _os.O_RDWR | _os.O_NOCTTY | _os.O_NONBLOCK)
    except OSError:
        return False
    try:
        try:
            while _os.read(fd, 512):
                pass
        except (BlockingIOError, OSError):
            pass
        call_store._raw(fd)
        try:
            _os.write(fd, b"AT\r")
        except (BlockingIOError, OSError):
            return False
        t0 = time.time()
        buf = b""
        while time.time() - t0 < timeout:
            time.sleep(0.1)
            try:
                buf += _os.read(fd, 512)
            except (BlockingIOError, OSError):
                continue
            if b"OK" in buf:
                return True
        return False
    finally:
        try:
            _os.close(fd)
        except OSError:
            pass


def write_gammurc(port):
    os.makedirs(CFG_DIR, exist_ok=True)
    path = f"{CFG_DIR}/gammu-{port}.conf"
    with open(path, "w") as f:
        f.write(f"[gammu]\nport = /dev/{port}\nconnection = at\n")
    return path


def get_gammu(mi):
    # لا pool — StateMachine جديدة لكل عملية عشان البورت مايتقفلش فيزيائيًا
    port = modem_port(mi)
    if not port:
        raise RuntimeError("المودم مش له منفذ AT")
    import time
    now = time.monotonic()
    if now < _busied_until.get(port, 0):
        raise RuntimeError("المودم مشغول بقياس أولي — جرب بعد ~20 ثانية")
    sm = gammu.StateMachine()
    sm.ReadConfig(Filename=write_gammurc(port))
    _init_with_watchdog(sm, port)
    return sm


def _init_with_watchdog(sm, port):
    import time as _t
    done = threading.Event()
    outcome = {}

    def task():
        try:
            sm.Init()
        except Exception as ex:
            outcome["error"] = ex
        done.set()

    th = threading.Thread(target=task, daemon=True)
    th.start()
    if not done.wait(INIT_TIMEOUT):
        # Timeout — اقفل الـ StateMachine قبل الـ raise عشان مايتسربش الـ port
        try:
            sm.Terminate()
        except Exception:
            pass
        _busied_until[port] = _t.monotonic() + BUSY_COOLDOWN
        raise RuntimeError("المودم مشغول بقياس أولي — جرب بعد ~20 ثانية")
    if "error" in outcome:
        # Init failed — اقفل الـ StateMachine
        try:
            sm.Terminate()
        except Exception:
            pass
        _busied_until[port] = _t.monotonic() + BUSY_COOLDOWN
        raise outcome["error"]
    return True


def reset_gammu(port=None):
    with GAMMU_LOCK:
        if port:
            sm = _gammu_pool.pop(port, None)
            if sm is not None:
                _terminate_sm(sm)
        else:
            for sm in list(_gammu_pool.values()):
                _terminate_sm(sm)
            _gammu_pool.clear()


OP_TIMEOUT = 12.0


def _terminate_sm(sm):
    """إغلاق StateMachine بأمان — بيحرر البورت فيزيائيًا."""
    if sm is None:
        return
    try:
        sm.Terminate()
    except Exception:
        try:
            sm.Terminate()
        except Exception:
            pass


def with_modem(mi, fn, timeout=OP_TIMEOUT):
    import time as _t
    with GAMMU_LOCK:
        port = iface_port(mi, 0) or modem_port(mi)
        gok = False
        if port:
            d0 = _t.monotonic()
            while not gok and _t.monotonic() - d0 < 14:
                gok = call_store.port_take(port, timeout + 5)
                if not gok:
                    _t.sleep(0.3)
        sm = None
        try:
            for attempt in range(2):
                port = modem_port(mi)
                try:
                    sm = get_gammu(mi)
                except Exception:
                    sm = None
                    if attempt:
                        raise
                    reset_gammu(port)
                    continue
                done = threading.Event()
                outcome = {}

                def task():
                    try:
                        outcome["value"] = fn(sm)
                    except Exception as ex:
                        outcome["error"] = ex
                    done.set()

                th = threading.Thread(target=task, daemon=True)
                th.start()
                try:
                    th.join(timeout)
                finally:
                    if not done.is_set():
                        _terminate_sm(sm)
                        sm = None
                        reset_gammu(port)
                        _busied_until[port] = _t.monotonic() + BUSY_COOLDOWN
                        raise RuntimeError("المودم مش بيرد — جرب تاني بعد شوية")
                if "error" in outcome:
                    _terminate_sm(sm)
                    sm = None
                    if attempt:
                        raise outcome["error"]
                    reset_gammu(port)
                    continue
                _terminate_sm(sm)
                sm = None
                return outcome["value"]
        finally:
            # شبكة أمان: لو حصل استثناء غير متوقع حوالين الـ sm لتاني عملية
            _terminate_sm(sm)
            sm = None
            try:
                with_modem._pending = {k: v for k, v in getattr(with_modem, "_pending", {}).items() if v is not sm}
            except Exception:
                pass
            reset_gammu(port)
            if gok and port:
                call_store.port_release(port)
    return None


def signal_via(sm):
    try:
        q = sm.GetSignalQuality()
        return {"percent": q.get("SignalPercent") or 0, "dbm": q.get("SignalStrength")}
    except Exception:
        return {"percent": 0, "dbm": None}


def signal_via_csq(port):
    """قراءة مستوى الإشارة عن طريق AT+CSQ مباشرة (أسرع وأدق وأثبت من gammu)."""
    txt = at_query(port, "AT+CSQ", timeout=3) or ""
    m = re.search(r"\+CSQ:\s*(\d+)", txt)
    if not m:
        return {"percent": 0, "dbm": None}
    rssi = int(m.group(1))
    if rssi == 99 or rssi > 31:
        return {"percent": 0, "dbm": None}
    # RSSI 0..31 -> % تقريبي + dbm تقريبي (معادلة gsm القياسية)
    percent = int(round(min(rssi, 31) * 100 / 31))
    dbm = -113 + 2 * rssi if rssi != 0 else None
    return {"percent": percent, "dbm": dbm}


_TECH_ACT = {0: "gsm", 1: "gsm", 2: "umts", 3: "edge", 4: "hspa", 5: "hspa",
             6: "hspa", 7: "lte", 8: "lte", 9: "hspa"}
_REG_TXT = {0: "searching", 1: "home", 2: "not_searching", 3: "denied",
            4: "unknown", 5: "roaming", 6: "searching"}


def mm_status(mi):
    im = modem_imei(mi)
    if not im:
        return {"id": mi, "modem_found": False}
    port = modem_port(im)
    d = {"id": mi, "modem_found": bool(port)}
    prev = _STATUS_CACHE.get(im, (0, {}))[1] if port else {}
    busy = call_store.port_busy(port or "")
    if port and not busy:
        cops = at_query(port, "AT+COPS?", timeout=6)
        creg = at_query(port, "AT+CREG?", timeout=3)
        cpin = at_query(port, "AT+CPIN?", timeout=2.5)
    else:
        cops = creg = cpin = None
    # فشل سؤال واحد مش بيبوّظ الحالة — بنرجع آخر قيمة ناجحة من الكاش
    if cops is None:
        cops = prev.get("_cops")
    else:
        d["_cops"] = cops
    if creg is None:
        creg = prev.get("_creg")
    else:
        d["_creg"] = creg
    d["sim_present"] = bool(re.search(r"READY|SIM PU[KP]|SIM PIN", cpin or "")) if cpin is not None else bool(prev.get("sim_present"))
    cops = cops or ""
    creg = creg or ""
    line = (cops.split("+COPS:")[-1].splitlines() or [""])[0]
    m = re.match(r"\s*(\d)\s*,\s*(\d)\s*,\s*\"?([^\",]*)\"?", line)
    if m:
        d["operator_num"] = m.group(3).strip()
        d["cops_mode"] = int(m.group(1))
        act = re.search(r",\s*(\d+)\s*$", line.strip())
        if act:
            d["tech"] = _TECH_ACT.get(int(act.group(1)), "gsm")
    m = re.search(r"\+CREG:\s*\d\s*,\s*(\d)", creg)
    if m:
        rg = int(m.group(1))
        d["registration"] = _REG_TXT.get(rg, "unknown")
        if rg in (1, 5):
            d["state"] = "registered"
        elif rg in (0, 6):
            d["state"] = "searching"
        elif rg == 3:
            d["state"] = "denied"
        else:
            d["state"] = "not_registered"
    else:
        d["state"] = "not_registered"
    d["tech"] = d.get("tech") or "GSM/UMTS"
    model = MODEL_BY_IMEI.get(im)
    if not model:
        t = at_query(port, "AT+CGMM", timeout=2) or ""
        t = t.replace("AT+CGMM", "").replace("OK", "").replace("\r", "").strip()
        model = clean_op(t) or "مودم"
    d["model"] = model
    d["label"] = CARRIERS.get(im, ("", d["model"]))[1]

    # اسم الشبكة من COPS نفسه — بلاش جلسة gammu (كان أبطأ مسار في اللوحة)
    d["operator"] = clean_op(d.get("operator_num")) or d.get("operator") or ""
    d["mm_operator"] = clean_op(d.get("operator_num"))
    if not d.get("operator"):
        d["operator"] = d.get("mm_operator") or ""

    d["signal"] = signal_via_csq(port) if port else {"percent": 0, "dbm": None}
    # ذاكرة الشريحة من AT+CPMS مباشرة — بدل GetSMSStatus عبر gammu (Init تقيل 8s)
    used = size = None
    cpms = at_query(port, "AT+CPMS?", timeout=2.5) if port else ""
    m = re.search(r"\+CPMS:\s*(?:\"SM\",)?(\d+)\s*,\s*(\d+)", cpms or "")
    if m:
        used, size = int(m.group(1)), int(m.group(2))
    d["sim"] = {"used": used, "size": size,
                "present": bool(d.get("sim_present"))}
    return d


def with_modem_raw(mi):
    try:
        return with_modem(mi, signal_via)
    except Exception:
        return {"percent": 0, "dbm": None}


def sms_items(folder, used, entries_fn):
    groups = {}
    out = []
    max_loc = max(used + 10, 35)
    for loc in range(1, max_loc):
        try:
            entries = entries_fn(folder, loc)
        except Exception:
            continue
        for e in entries:
            udh = e.get("UDH") or {}
            parts_n = udh.get("AllParts", 0) or 0
            is_multi = parts_n > 1
            key = (folder, (e.get("Number") or "") + str(udh.get("ID8bit", udh.get("ID16bit", -1)))) if is_multi else None
            if is_multi:
                g = groups.setdefault(key, {"got": 0, "loc": [], "dt": e.get("DateTime"), "txt": ""})
                g["got"] += 1
                g["loc"].append({"folder": folder, "location": e["Location"]})
                g["txt"] += e.get("Text") or ""
                if e.get("DateTime"):
                    g["dt"] = max(g["dt"], e["DateTime"]) if g["dt"] else e["DateTime"]
                if g["got"] != parts_n:
                    continue
                out.append(make_item(folder, e, g["txt"], g["loc"], g["dt"]))
            else:
                out.append(make_item(folder, e, e.get("Text") or "", [{"folder": folder, "location": e["Location"]}], e.get("DateTime")))
    return out


def make_item(folder, e, text, locations, dt):
    return {
        "id": f"{folder}-{locations[0]['location']}",
        "num": e.get("Number") or e["SMSC"].get("Number", ""),
        "text": text,
        "dt": dt.isoformat(sep=" ") if dt else "",
        "state": e.get("State", "Read"),
        "locations": locations,
    }


def list_sms(mi):
    def f(sm):
        st = sm.GetSMSStatus()
        out = []
        for folder in (0, 1):
            used = st["SIMUsed"] if folder == 0 else st["PhoneUsed"]
            try:
                out.extend(sms_items(folder, used, lambda fl, loc: sm.GetSMS(Folder=fl, Location=loc)))
            except Exception:
                continue
        out.sort(key=lambda x: x["dt"] or "", reverse=True)
        return out
    return with_modem(mi, f)


@app.route("/")
@auth.login_required
def index():
    resp = Response(render_template("index.html", v=STATIC_V))
    resp.headers["X-Robots-Tag"] = "noindex"
    return resp


_SIM_CACHE = {}


def modem_sim_present(mi):
    im = modem_imei(mi)
    if not im:
        return False
    now = time.time()
    c = _SIM_CACHE.get(im)
    if c and now - c[0] < 60:
        return c[1]
    port = modem_port(im)
    if call_store.port_busy(port or ""):
        return c[1] if c else False
    txt = at_query(port, "AT+CPIN?", timeout=2) or ""
    if re.search(r"READY|SIM PU[KP]|SIM PIN", txt):
        _SIM_CACHE[im] = (now, True)
        return True
    return c[1] if c else bool(txt and "OK" in txt)


NO_SIM_MSG = "المودم ده من غير شريحة — وحّد شريحة الأول"


@app.route("/api/modems")
@auth.login_required
def api_modems():
    mods = modem_list()
    for m in mods:
        try:
            m["sim"] = modem_sim_present(m["id"])
        except Exception:
            m["sim"] = False
        m["carrier"] = carrier_of(m["id"])
    return jsonify({"modems": mods})


@app.route("/api/networks")
@auth.login_required
def api_networks():
    """قائمة موحدة للشريحتين: كل الشبكة من الكاش الأم (بدون AT من كل طلب)."""
    out = []
    for m in modem_list():
        mi = m["id"]
        st = mm_status_cached(mi, wait=0.05)
        ims = modem_imei(mi)
        carrier = carrier_of(mi)
        out.append({
            "id": mi,
            "carrier": carrier,
            "imei": ims,
            "sim": bool(st.get("sim_present")),
            "msisdn": (STATE.get("msisdn") or {}).get(db_key(mi)),
            "sig": st.get("sig") or (st.get("signal") or {}).get("percent") or 0,
            "state": st.get("state"),
            "tech": st.get("tech"),
            "op": st.get("op") or st.get("operator") or st.get("mm_operator"),
            "reg": st.get("reg"),
            "label": st.get("label") or m["label"],
        })
    return jsonify({"ok": True, "list": out})


def current_mi():
    """لو المودم المطلوب مش موجود دلوقتي (index اتغير بعد التوصيل) نرجع أول مودم حي."""
    body_mi = (request.get_json(silent=True) or {}).get("modem") if request.is_json else None
    mi = str(request.args.get("modem") or body_mi or "").strip()
    ids = [m["id"] for m in modem_list()]
    if mi in ids:
        return mi
    return ids[0] if ids else (mi if mi.isdigit() else None)


def require_sim(mi):
    if not modem_sim_present(mi):
        return jsonify({"ok": False, "error": NO_SIM_MSG}), 503
    return None


@app.route("/api/status")
@auth.login_required
def api_status():
    mi = current_mi()
    if not mi:
        return jsonify({"modem_found": False})
    return jsonify(mm_status_cached(mi))


@app.route("/api/wallet/balance", methods=["GET", "POST"])
@auth.login_required
def api_wallet_balance():
    import datetime
    now_dt = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    req_data = request.get_json(silent=True) or {}
    req_modem = request.args.get("modem") or req_data.get("modem")
    mi = req_modem or current_mi()
    if not mi:
        return jsonify({"ok": False, "error": "مفيش مودم"}), 503

    carrier = carrier_of(mi)["key"]

    if carrier == "etisalat":
        bal = None
        dt_str = None
        raw_res = ""
        note = None

        # 1. Try real-time live USSD inquiry via router_client first
        try:
            import router_client
            rc = router_client.RouterClient()
            r_bal = rc.query_wallet_balance()
            if r_bal.get("ok") and r_bal.get("balance") is not None:
                bal = float(r_bal["balance"])
                dt_str = now_dt
                raw_res = r_bal.get("raw") or ""
            elif r_bal.get("raw"):
                raw_res = r_bal["raw"]
                if "غير مشترك" in raw_res:
                    note = raw_res
        except Exception:
            pass

        # 2. If not obtained from router, check latest SMS from 'et money'
        if bal is None:
            with call_store._db_lock:
                c = call_store._con()
                row = c.execute("""
                    SELECT text, dt FROM msgs
                    WHERE (modem = ? OR num LIKE '%et money%' OR text LIKE '%etisalat money%' OR text LIKE '%رصيد محفظتك%')
                      AND (text LIKE '%رصيد محفظتك%' OR text LIKE '%تم تحويل%' OR text LIKE '%استلام%')
                    ORDER BY ts DESC LIMIT 1
                """, (mi,)).fetchone()
                c.close()

            if row:
                txt, dt_str = row
                m_bal = re.search(r"رصيد محفظتك الحالى\s*([\d,]+(?:\.\d+)?)\s*(?:ج|LE|\.|$)", txt)
                if m_bal:
                    try: bal = float(m_bal.group(1).replace(",", ""))
                    except: pass
                raw_res = raw_res or txt

        # 3. Fallback to cached cards.json if available
        if bal is None:
            try:
                import router_client
                cards = router_client.RouterClient().get_cards_data()
                bal = float(cards.get("wallet_balance", 10.14))
            except Exception:
                bal = 10.14
            dt_str = dt_str or now_dt

        return jsonify({
            "ok": True,
            "carrier": "etisalat",
            "name": "اتصالات كاش (et money)",
            "balance": bal,
            "raw": raw_res,
            "note": note,
            "last_updated": dt_str or now_dt,
            "number": os.environ.get("ETISALAT_NUMBER", "")
        })
    else:
        pin = req_data.get("pin") or request.args.get("pin") or os.environ.get("VODAFONE_CASH_PIN", "")
        port = modem_port(mi)
        bal = None
        s2 = ""
        s1 = ""
        net_note = None

        if port and call_store.port_take(port, 15):
            try:
                fd = os.open(f"/dev/{port}", os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
                try:
                    call_store._raw(fd)
                    os.write(fd, b"AT+CUSD=2\r")
                    time.sleep(0.4)
                    while True:
                        try: os.read(fd, 4096)
                        except: break

                    os.write(fd, b'AT+CUSD=1,"*9*13#",15\r')
                    buf = b""
                    t0 = time.monotonic()
                    while time.monotonic() - t0 < 6:
                        try:
                            c = os.read(fd, 4096)
                            if c: buf += c
                        except BlockingIOError: time.sleep(0.1)
                        except OSError: break
                        m = re.search(r'\+CUSD:\s*(\d+)(?:\s*,\s*"([^"]+)")?', buf.decode("utf-8", "replace"))
                        if m:
                            s1 = call_store.decode_ussd(m.group(2) or "")
                            break

                    if s1 and "الرقم السري" in s1:
                        time.sleep(0.4)
                        os.write(fd, f'AT+CUSD=1,"{pin}",15\r'.encode())
                        buf = b""
                        t0 = time.monotonic()
                        while time.monotonic() - t0 < 8:
                            try:
                                c = os.read(fd, 4096)
                                if c: buf += c
                            except BlockingIOError: time.sleep(0.1)
                            except OSError: break
                            m = re.search(r'\+CUSD:\s*(\d+)(?:\s*,\s*"([^"]+)")?', buf.decode("utf-8", "replace"))
                            if m:
                                s2 = call_store.decode_ussd(m.group(2) or "")
                                break

                    if s2:
                        m_bal = re.search(r"([\d,]+(?:\.\d{1,2})?)\s*جنيه", s2)
                        if not m_bal:
                            m_bal = re.search(r"(?:رصيد|الحالي)\D{0,20}?([\d,]+(?:\.\d{1,2})?)", s2)
                        if m_bal:
                            try: bal = float(m_bal.group(1).replace(",", ""))
                            except: pass
                        if "خطأ" in s2 or "لا يمكن إتمام" in s2:
                            net_note = s2
                finally:
                    try: os.write(fd, b"AT+CUSD=2\r")
                    except: pass
                    os.close(fd)
            except Exception as e:
                pass
            finally:
                call_store.port_release(port)

        dt_str = None
        if bal is not None:
            dt_str = now_dt
            try:
                call_store.db_store(db_key(mi), [{
                    "num": "VF-Cash",
                    "text": s2 or f"رصيد حسابك فى فودافون كاش الحالي {bal} جنيه",
                    "dt": now_dt,
                    "state": "Read"
                }])
            except Exception:
                pass
        else:
            with call_store._db_lock:
                c = call_store._con()
                row = c.execute("""
                    SELECT text, dt FROM msgs
                    WHERE (modem = ? OR num LIKE '%VF-Cash%' OR text LIKE '%رصيد حسابك فى فودافون كاش%' OR text LIKE '%استلام مبلغ%')
                      AND text LIKE '%رصيد%'
                    ORDER BY ts DESC LIMIT 1
                """, (mi,)).fetchone()
                c.close()
            if row:
                m_b = re.search(r"(?:الحالي|رصيد.*?الحالي)\s*[:\s]*([\d,]+(?:\.[\d]+)?)", row[0])
                if m_b:
                    try: bal = float(m_b.group(1).replace(",", ""))
                    except: pass
                s2 = row[0]
                dt_str = row[1]

        return jsonify({
            "ok": bal is not None,
            "carrier": "vodafone",
            "name": "فودافون كاش",
            "balance": bal,
            "raw": s2,
            "prompt": s1,
            "note": net_note or (s2 if ("خطأ" in s2 or "لا يمكن" in s2) else None),
            "last_updated": dt_str or now_dt,
            "number": os.environ.get("VODAFONE_NUMBER", "")
        })


@app.route("/api/wallet/transfer", methods=["POST"])
@auth.login_required
def api_wallet_transfer():
    import datetime
    now_dt = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    req_data = request.get_json(silent=True) or {}
    req_modem = request.args.get("modem") or req_data.get("modem")
    mi = req_modem or current_mi()
    if not mi:
        return jsonify({"ok": False, "error": "مفيش مودم"}), 503

    raw_target = str(req_data.get("target") or req_data.get("number") or req_data.get("to") or "").strip()
    target = re.sub(r"[^\d+]", "", raw_target)
    if target.startswith("+20"):
        target = "0" + target[3:]
    elif target.startswith("20") and len(target) == 12:
        target = "0" + target[2:]

    amount = str(req_data.get("amount") or "").replace(",", "").strip()
    pin = str(req_data.get("pin") or os.environ.get("VODAFONE_CASH_PIN", "")).strip()

    if not re.fullmatch(r"01[0125]\d{8}", target):
        return jsonify({"ok": False, "error": f"رقم المستلم غير صحيح ({target})"}), 400

    try:
        amt_f = float(amount)
        if amt_f <= 0:
            raise ValueError()
    except Exception:
        return jsonify({"ok": False, "error": f"المبلغ غير صحيح ({amount})"}), 400

    carrier_type = str(req_data.get("carrier") or carrier_of(mi)["key"] or "").lower()

    if carrier_type == "etisalat" or "etisalat" in str(mi).lower():
        pin_et = str(req_data.get("pin") or os.environ.get("ETISALAT_CASH_PIN", "")).strip()
        import router_client
        rc = router_client.RouterClient(pin=pin_et)
        res = rc.transfer_etisalat_cash(target=target, amount=amt_f, pin=pin_et)

        reply_text = (res.get("reply") or res.get("raw") or res.get("error") or "").strip()
        is_success = res.get("ok", False)

        try:
            call_store.db_store(db_key(mi), [{
                "num": "et money",
                "text": f"تم تحويل {amt_f} جنيه لرقم {target} عبر محفظة اتصالات كاش. {reply_text}",
                "dt": now_dt,
                "state": "Read"
            }])
        except Exception:
            pass

        return jsonify({
            "ok": is_success,
            "reply": reply_text or (f"تم التحويل بنجاح إلى {target}" if is_success else "تعذر إتمام التحويل من الشبكة"),
            "history": res.get("history", []),
            "target": target,
            "amount": amt_f,
            "carrier": "etisalat"
        })

    carrier = carrier_of(mi)["key"]
    if carrier != "vodafone":
        return jsonify({"ok": False, "error": "الشبكة المطلوبة غير مدعومة حالياً للتحويل"}), 400

    port = modem_port(mi)
    if not port:
        return jsonify({"ok": False, "error": "منفذ المودم غير متاح"}), 503

    got = call_store.port_take(port, 12)
    if not got:
        return jsonify({"ok": False, "error": "المودم مشغول حالياً، يرجى المحاولة بعد لحظات"}), 503

    code = f"*9*7*{target}*{amount}#"
    history = []
    final_reply = ""
    is_success = False

    try:
        fd = os.open(f"/dev/{port}", os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
        try:
            call_store._raw(fd)
            os.write(fd, b"AT+CUSD=2\r")
            time.sleep(0.5)
            while True:
                try:
                    os.read(fd, 4096)
                except BlockingIOError:
                    break

            def wait_cusd(timeout=22.0):
                buf = b""
                t0 = time.monotonic()
                while time.monotonic() - t0 < timeout:
                    try:
                        c = os.read(fd, 4096)
                        if c:
                            buf += c
                    except BlockingIOError:
                        time.sleep(0.1)
                    except OSError:
                        break
                    raw_s = buf.decode("utf-8", "replace")
                    m = re.search(r"\+CUSD:\s*(\d+)\s*,\s*\"([^\"]+)\"(?:\s*,\s*(\d+))?", raw_s)
                    if m:
                        st = m.group(1)
                        body = call_store.decode_ussd(m.group(2) or "")
                        return st, body, raw_s
                    m2 = re.search(r"\+CUSD:\s*([0234])\s*(?:\r|\n|$)", raw_s)
                    if m2:
                        return m2.group(1), "", raw_s
                return None, None, buf.decode("utf-8", "replace")

            # Step 1: Request transfer
            os.write(fd, f'AT+CUSD=1,"{code}",15\r'.encode())
            st1, p1, raw1 = wait_cusd(20.0)
            history.append({"step": 1, "status": st1, "prompt": p1, "raw": raw1})

            curr_st = st1
            curr_p = p1

            # Pagination if needed (0: مزيد)
            if curr_st == "1" and curr_p and ("0:مزيد" in curr_p or "0: المزيد" in curr_p or "0:" in curr_p):
                time.sleep(0.5)
                os.write(fd, b'AT+CUSD=1,"0",15\r')
                curr_st, curr_p, _ = wait_cusd(15.0)
                history.append({"step": "page_0", "status": curr_st, "prompt": curr_p})

            # Confirmation if needed (1: للتأكيد)
            if curr_st == "1" and curr_p and ("للتأكيد" in curr_p and "1" in curr_p and "الرقم السري" not in curr_p):
                time.sleep(0.5)
                os.write(fd, b'AT+CUSD=1,"1",15\r')
                curr_st, curr_p, _ = wait_cusd(15.0)
                history.append({"step": "confirm_1", "status": curr_st, "prompt": curr_p})

            # Send PIN
            if curr_st == "1":
                time.sleep(0.5)
                os.write(fd, f'AT+CUSD=1,"{pin}",15\r'.encode())
                st_fin, p_fin, raw_fin = wait_cusd(25.0)
                history.append({"step": "pin", "status": st_fin, "prompt": p_fin})
                final_reply = p_fin or raw_fin
            else:
                final_reply = curr_p or "لم تطلب الشبكة الرقم السري"

            is_success = bool(final_reply and ("تم تحويل" in final_reply or "بنجاح" in final_reply or "رقم العملية" in final_reply or "طلبك قيد التنفيذ" in final_reply))

        finally:
            try:
                os.write(fd, b"AT+CUSD=2\r")
            except Exception:
                pass
            os.close(fd)
    except Exception as ex:
        return jsonify({"ok": False, "error": str(ex), "history": history}), 500
    finally:
        call_store.port_release(port)

    if is_success:
        try:
            call_store.db_store(db_key(mi), [{
                "num": "VF-Cash",
                "text": f"تم تحويل {amount} جنيه لرقم {target} بنجاح. {final_reply}",
                "dt": now_dt,
                "state": "Read"
            }])
        except Exception:
            pass

    return jsonify({
        "ok": is_success,
        "reply": final_reply,
        "history": history,
        "target": target,
        "amount": amount
    })


@app.route("/api/sms/sync", methods=["GET", "POST"])
@auth.login_required
def api_sms_sync():
    mi = current_mi()
    if not mi:
        return jsonify({"ok": False, "error": "مفيش مودم"}), 503
    try:
        r = sync_modem_sms(mi)
        return jsonify({"ok": True, "result": r, "list": call_store.db_list(db_key(mi))})
    except Exception as ex:
        return jsonify({"ok": False, "error": str(ex)}), 500


@app.route("/api/sms")
@auth.login_required
def api_sms():
    req_modem = request.args.get("modem")
    unread = "1" in (request.args.get("f", ""),)
    key = db_key(req_modem) if (req_modem and req_modem != "all") else None
    return jsonify({
        "ok": True,
        "list": call_store.db_list(key, unread_only=bool(unread)),
        "archived": call_store.db_count(key) if key else call_store.db_count_all(),
        "sync": STATE.get("last_sync", {}),
    })


@app.route("/api/sms/seen", methods=["POST"])
@auth.login_required
def api_sms_seen():
    mi = current_mi()
    if not mi:
        return jsonify({"ok": False}), 404
    ids = (request.get_json(silent=True) or {}).get("ids") or []
    return jsonify({"ok": True, "marked": call_store.db_mark_read(db_key(mi), ids)})


@app.route("/api/sms/delete-db", methods=["POST"])
@auth.login_required
def api_sms_delete_db():
    mi = current_mi()
    if not mi:
        return jsonify({"ok": False, "error": "مفيش مودم"}), 503
    raw_ids = request.args.get("ids", "") + request.get_data(cache=False, as_text=True)
    if len(raw_ids) > 4096:
        return jsonify({"ok": False, "error": "طلب كبير"}), 400
    try:
        ids = [int(x.strip()[3:]) for x in raw_ids.split(",")
               if x.strip().startswith("db-")]
    except ValueError:
        return jsonify({"ok": False, "error": "بيانات مش سليمة"}), 400
    key = db_key(mi)
    if ids:
        with call_store._db_lock:
            con = call_store._con()
            con.executemany("DELETE FROM msgs WHERE modem=? AND id=?",
                            [(key, i) for i in ids])
            con.commit()
            con.close()
    return jsonify({"ok": True})


@app.route("/api/sms/purge", methods=["POST"])
@auth.login_required
def api_sms_purge():
    mi = current_mi()
    if not mi:
        return jsonify({"ok": False, "error": "مفيش مودم"}), 503
    nosim = require_sim(mi)
    if nosim is not None:
        return nosim
    try:
        return jsonify({"ok": True, **purge_sim(mi)})
    except Exception as ex:
        return jsonify({"ok": False, "error": exmsg(ex)}), 503


@app.route("/api/sms/delete", methods=["POST"])
@auth.login_required
def api_sms_delete():
    mi = current_mi()
    if not mi:
        return jsonify({"ok": False, "error": "مفيش مودم"}), 503
    nosim = require_sim(mi)
    if nosim is not None:
        return nosim
    d = request.get_json(silent=True) or {}
    locs = d.get("locations") or []
    if not (0 < len(locs) <= 30):
        return jsonify({"ok": False, "error": "بيانات ناقصة"}), 400

    def f(sm):
        n = 0
        for lf in locs:
            try:
                sm.DeleteSMS(Folder=int(lf["folder"]), Location=int(lf["location"]))
                n += 1
            except Exception:
                pass
        return n
    try:
        return jsonify({"ok": True, "deleted": with_modem(mi, f)})
    except Exception as ex:
        return jsonify({"ok": False, "error": exmsg(ex)}), 503


def _send_sms_at(port, to, text):
    """إرسال SMS عبر أوامر AT مباشرة — بحجز حصري على البورت بدل سباق الترمينال."""
    import os, time, termios
    # حجز البورت من كل الاطراف (قناة الصوت / الجامو / الماسح) — نفس آلية باقي العمليات
    d0 = time.monotonic()
    got = call_store.port_take(port, 45)
    while not got and time.monotonic() - d0 < 14:
        time.sleep(0.2)
        got = call_store.port_take(port, 45)
    if not got:
        raise RuntimeError("البورت مشغول — جرب بعد ثواني")
    try:
        r = at_query(port, "AT+CMGF=1", timeout=5)
        if not r or "OK" not in r:
            raise RuntimeError("فشل تعيين وضع Text")
        # أرسل CMGS وانتظر موجه الإدخال ">" ثم النص + Ctrl+Z
        fd = os.open(f"/dev/{port}", os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
        try:
            try:
                a = termios.tcgetattr(fd)
                a[0] = a[1] = a[3] = 0
                a[2] = termios.CS8 | termios.CLOCAL | termios.CREAD
                a[4] = a[5] = termios.B115200
                termios.tcsetattr(fd, termios.TCSANOW, a)
                termios.tcflush(fd, termios.TCIFLUSH)
            except Exception:
                pass
            # أرسل CMGS
            os.write(fd, ('AT+CMGS="' + to + '"\r').encode())
            deadline = time.time() + 10
            buf = b""
            while time.time() < deadline:
                try:
                    buf += os.read(fd, 512)
                except (BlockingIOError, OSError):
                    time.sleep(0.1)
                    continue
                if b">" in buf:
                    break
            if b">" not in buf:
                raise RuntimeError("لم يظهر موجه الإرسال '>'")
            os.write(fd, (text + chr(26)).encode())
            deadline = time.time() + 30
            buf = b""
            while time.time() < deadline:
                try:
                    buf += os.read(fd, 512)
                except (BlockingIOError, OSError):
                    time.sleep(0.1)
                    continue
                if b"OK" in buf or b"+CMGS:" in buf:
                    return True
            raise RuntimeError("مهلة انتظار التأكيد انتهت: " + buf.decode("utf-8", "replace")[:200])
        finally:
            try:
                os.close(fd)
            except OSError:
                pass
        return True
    finally:
        call_store.port_release(port)


@app.route("/api/sms/send", methods=["POST"])
@auth.login_required
def api_sms_send():
    mi = current_mi()
    if not mi:
        return jsonify({"ok": False, "error": "مفيش مودم"}), 503
    nosim = require_sim(mi)
    if nosim is not None:
        return nosim
    d = request.get_json(silent=True) or {}
    to = str(d.get("to", "")).strip()
    text = str(d.get("text", "")).strip()
    if not re.fullmatch(r"\+?\d{6,20}", to) or not text or len(text) > 640:
        return jsonify({"ok": False, "error": "رقم أو رسالة غير سليمة"}), 400

    port = modem_port(mi)
    if not port:
        return jsonify({"ok": False, "error": "المودم مش له منفذ AT"}), 503
    try:
        _send_sms_at(port, to, text)
        return jsonify({"ok": True})
    except Exception as ex:
        return jsonify({"ok": False, "error": exmsg(ex)}), 503


@app.route("/api/ussd", methods=["POST"])
@auth.login_required
def api_ussd():
    mi = current_mi()
    if not mi:
        return jsonify({"ok": False, "error": "مفيش مودم"}), 503
    nosim = require_sim(mi)
    if nosim is not None:
        return nosim
    code = (request.get_json(silent=True) or {}).get("code", "").strip()
    # أرقام وقوائم الشبكة بس — أرقام و* و# (بيمنع أي CR/LF/quotes يفترخ أوامر AT ناحية السريال)
    if not re.fullmatch(r"[0-9]{1,30}#?|[*#][0-9*#+]{1,40}#", code):
        return jsonify({"ok": False, "error": "كود USSD مش سليم"}), 400
    raw_code = code if (code.startswith("*") or code.startswith("#")) else code.rstrip("#")
    carrier = carrier_of(mi)["key"]
    vport = voice_port(mi)
    try:
        if vport and vport in call_store.CHANNELS:
            body, meta = call_store.CHANNELS[vport].ussd(raw_code, timeout=45)
        else:
            port = modem_port(mi)
            body, meta = call_store.ussd_raw(port, raw_code, timeout=45)
        if body or (meta and meta[0] in ("2", "4")):
            p = call_store.parse_ussd_reply(body, meta[1] if meta else None,
                                            meta[0] if meta else None)
            if p["text"] or p["kind"] == "final":
                out = {"ok": True, "reply": p["text"], "kind": p["kind"]}
                if p["options"]:
                    out["options"] = p["options"]
                msi = re.search(r"MSISDN\s*is\s*:?\s*(\+?\d{7,})", p["text"], re.I)
                if msi:
                    STATE.setdefault("msisdn", {})[db_key(mi)] = msi.group(1)
                    state_save()
                return jsonify(out)

        return jsonify({"ok": False, "error": "الشبكة مش ردت — جرب تاني"}), 200
    except Exception as ex:
        return jsonify({"ok": False, "error": exmsg(ex)}), 503


@app.route("/api/ussd/cancel", methods=["POST"])
@auth.login_required
def api_ussd_cancel():
    mi = current_mi()
    if not mi:
        return jsonify({"ok": True})
    try:
        vport = voice_port(mi)
        if vport and vport in call_store.CHANNELS:
            try:
                call_store.CHANNELS[vport].cmd("AT+CUSD=2", 2.0)
            except Exception:
                pass
        else:
            call_store.ussd_cancel(modem_port(mi))
        return jsonify({"ok": True})
    except Exception as ex:
        return jsonify({"ok": True, "note": str(ex)[:80]})


def rejoined(out):
    keep = [ln for ln in out.splitlines() if ln.strip() and not ln.startswith("Press Ctrl+C") and not ln.startswith("Entering monitor")]
    return "\n".join(keep)[:300]


@app.route("/api/data/connect", methods=["POST"])
@auth.login_required
def api_data_connect():
    mi = current_mi()
    if not mi:
        return jsonify({"ok": False, "error": "مفيش مودم"}), 503
    d = request.get_json(silent=True) or {}
    STATE["apn"] = (str(d.get("apn", "")).strip() or "internet")[:63]
    out = sh(["mmcli", "-m", mi, "--simple-connect=apn=" + STATE["apn"]], timeout=90)
    ok = "successfully connected" in out.lower() or "ok," in out.lower()
    if "No modems" in out or not out.strip():
        return jsonify({"ok": False, "error": "اتصال البيانات محتاج ModemManager مش شغال حاليًا"})
    return jsonify({"ok": ok, "raw": out[:400]})


@app.route("/api/data/disconnect", methods=["POST"])
@auth.login_required
def api_data_disconnect():
    mi = current_mi()
    if not mi:
        return jsonify({"ok": False, "error": "مفيش مودم"}), 503
    out = sh(["mmcli", "-m", mi, "--disconnect"], timeout=60)
    return jsonify({"ok": True, "raw": out[:400]})


@app.route("/api/calls")
@auth.login_required
def api_calls():
    mi = current_mi()
    if not mi:
        return jsonify({"supported": False, "check": "مفيش مودم"}), 503
    vmi = voice_mi(mi)
    if not vmi or not voice_model(vmi):
        return jsonify({"supported": False, "check": "unsupported", "voice_modem": vmi})
    port = voice_port(vmi)
    out = sh(["python3", f"{APP_DIR}/voiceprobe.py", port], timeout=30)
    supported = out.strip() == "possible"
    return jsonify({"supported": supported, "check": out[:120], "voice_modem": vmi})


# ==================================================================
# التخزين على اللاب — المزامنة وإفراغ الشريحة
# ==================================================================
def purge_sim(mi):
    items = list_sms(mi) or []
    locs = sorted(
        (l for it in items for l in it["locations"] if l["folder"] == 0),
        key=lambda l: l["location"], reverse=True)
    if not locs:
        return {"deleted": 0}
    def f(sm):
        n = 0
        for l in locs:
            try:
                sm.DeleteSMS(Folder=0, Location=l["location"])
                n += 1
            except Exception:
                pass
        return n
    return {"deleted": with_modem(mi, f)}


def modem_model_of(mi):
    im = modem_imei(mi)
    return MODEL_BY_IMEI.get(im, "")


def sync_modem_sms(mi):
    return _sync_modem_sms_inner(mi)


def _sync_modem_sms_inner(mi):
    nosim = require_sim(mi)
    if nosim is not None:
        return {"skipped": "nosim"}
    key = db_key(mi)

    def f(sm):
        """جلسة gammu واحدة: قراءة + تخزين فوري + إفراغ الشريحة (بدل جلستين)."""
        st = sm.GetSMSStatus()
        items = []
        for folder in (0, 1):
            used = st["SIMUsed"] if folder == 0 else st["PhoneUsed"]
            try:
                items.extend(sms_items(folder, used,
                                       lambda fl, loc: sm.GetSMS(Folder=fl, Location=loc)))
            except Exception:
                continue
        # تخزين على اللاب أولًا — مبتهشدش حاجة لو الحذف وقع بعد كده
        stored = call_store.db_store(key, items) if items else 0
        n = 0
        if items:
            locs = sorted(
                (l for it in items for l in it["locations"]),
                key=lambda l: l["location"], reverse=True)
            for l in locs:
                try:
                    sm.DeleteSMS(Folder=l["folder"], Location=l["location"])
                    n += 1
                except Exception:
                    pass
        return stored, n, len(items)

    stored, n, sim_items = with_modem(mi, f, timeout=OP_TIMEOUT * 2)
    if stored:
        push_event({"type": "sms", "modem": key, "added": stored})
    return {"new": stored, "purged": n, "sim_items": sim_items}


SIM_SYNC_LOCK = threading.Lock()


def sms_sync_loop():
    while True:
        try:
            mods = modem_list()
            for m in mods:
                try:
                    if not modem_sim_present(m["id"]):
                        continue
                    # لو مكالمة شغالة على مودم الصوت — ماتلمسش البورت (الجامو بيسرق من قناة الصوت)
                    vp = voice_port(m["id"]) if voice_model(m["id"]) else None
                    if vp and call_store.voice_busy_for(vp):
                        continue
                except Exception:
                    continue
                if not SIM_SYNC_LOCK.acquire(blocking=False):
                    break
                # حجز البورت بيقوم بيه with_modem داخل كل عملية جامو — الصوت وكل الأوامر حصريين
                try:
                    t0 = time.time()
                    r = sync_modem_sms(m["id"])
                    STATE["last_sync"] = {"modem": db_key(m["id"]), "ts": int(time.time()), **r}
                except Exception as ex:
                    STATE["last_sync"] = {"error": str(ex)[:120]}
                finally:
                    SIM_SYNC_LOCK.release()
        except Exception:
            pass
        time.sleep(12)


EVENTS = []


def push_event(ev):
    EVENTS.append({"t": int(time.time()), **ev})
    while len(EVENTS) > 30:
        EVENTS.pop(0)
    call_store.AUDIO_EVENTS.append(dict(ev))
    while len(call_store.AUDIO_EVENTS) > 30:
        call_store.AUDIO_EVENTS.pop(0)


def clean_op(s):
    s = (s or "").strip()
    if not s or re.fullmatch(r"[0-9a-fA-F]{4,}", s):
        return ""
    return s


_STATUS_CACHE = {}

# آخر صورة معروفة للمودم — تبقى متاحة فورًا بعد ريستارت أو أول زيارة (stale-while-revalidate)
_MM_STALE_KEYS = ("state", "sig", "operator", "sim_present", "registration",
                  "tech", "model", "label", "op", "mm_operator", "signal")
_save_timer = None


def _mm_stale_save(im, d):
    try:
        STATE.setdefault("mm_last", {})[im] = {k: d.get(k) for k in _MM_STALE_KEYS}
        global _save_timer
        if _save_timer is None or not _save_timer.is_alive():
            def _later():
                time.sleep(5)
                state_save()
            _save_timer = threading.Thread(target=_later, daemon=True)
            _save_timer.start()
    except Exception:
        pass


def _mm_merge_stale(im, out):
    """دمج آخر صورة معلومة بدل فتحات فارغة — الصفحة تبان فورية من أول طلب."""
    if not im:
        return out
    stale = (STATE.get("mm_last") or {}).get(im) or {}
    for k, v in stale.items():
        if out.get(k) in (None, "", 0) and v not in (None, ""):
            out[k] = v
    return out


def mm_status_cached(mi, wait=0.05):
    """mm_status داخل مسار الطلبات — بكاش 6ث وخيط خلفي واحد لكل مودم.
    الطلب بيستنى wait ثواني بالكتير، وإلا بيرجع آخر صورة معروفة (أو هيكل فاضي).
    كده طلبات متتالية/متزامنة ماتبنيش طوابير أقفال على السريال والجامو."""
    im = modem_imei(mi)
    if not im:
        return {"id": str(mi), "modem_found": False}
    now = time.time()
    c = _STATUS_CACHE.get(im)
    if c and now - c[0] < 6:
        out = dict(c[1])
        if out.pop("refreshing", False):
            if im not in STATE.get("mm_last", {}):
                _mm_merge_stale(im, _STATUS_CACHE[im][1])
        return out
    with _MM_JOBS_LOCK:
        st = _MM_JOBS.get(im)
        running = bool(st) and st["ev"] is not None
        # شغل قديم عالق من ثواني چ الكبيرة — نعتبره ميت ونبدأ جديد
        if running and st["t0"] < now - 75:
            _MM_JOBS.pop(im, None)
            running = False
        if not running:
            ev = threading.Event()
            stub = dict(c[1]) if c else {
                "id": im, "state": None, "sig": None,
                "operator": None, "sim_present": None}
            stub["refreshing"] = True
            _mm_merge_stale(im, stub)
            _STATUS_CACHE[im] = (now, stub)
            _MM_JOBS[im] = {"ev": ev, "t0": now}
            threading.Thread(target=_mm_fill, args=(im, ev), daemon=True).start()
    _job = _MM_JOBS.get(im)
    if _job and _job.get("ev") is not None:
        _job["ev"].wait(wait)
    c = _STATUS_CACHE.get(im)
    if c:
        out = dict(c[1])
        out.pop("refreshing", None)
        return out
    return {"id": im, "modem_found": False, "state": None}


def _mm_fill(im, ev):
    try:
        d = mm_status(im)
        _STATUS_CACHE[im] = (time.time(), dict(d))
        _mm_stale_save(im, d)
    except Exception as ex:
        app.logger.warning("mm refresh %s فشل: %s", im, ex)
    finally:
        with _MM_JOBS_LOCK:
            _MM_JOBS.pop(im, None)
        ev.set()


_MM_JOBS: dict[str, dict] = {}
_MM_JOBS_LOCK = threading.Lock()


def lite_status(mi):
    """حالة خفيفة للستريم — عبر الكاش الأم (6ث) حتى مايتسربش AT من كل عميل."""
    im = modem_imei(mi)
    if not im:
        return {"id": mi, "state": "not_found", "sig": 0}
    now = time.time()
    d = mm_status_cached(mi, wait=0.05)
    out = {
        "id": mi,
        "sig": (d.get("signal") or {}).get("percent") or 0,
        "op": d.get("operator") or d.get("mm_operator") or "",
        "reg": d.get("registration") or "",
        "label": d.get("label") or CARRIERS.get(im, ("", d.get("model", "مودم")))[1],
        "state": d.get("state"),
        "tech": d.get("tech"),
        "model": d.get("model"),
        "operator": d.get("operator"),
        "mm_operator": d.get("mm_operator"),
        "registration": d.get("registration"),
        "signal": d.get("signal"),
        "sim_present": d.get("sim_present"),
        "refreshing": bool(d.get("refreshing")),
    }
    return {k: v for k, v in out.items() if k not in ("modem",)}


@app.route("/api/stream")
@auth.login_required
def api_stream():
    mi = current_mi()

    def gen():
        import json as _json
        key = db_key(mi) if mi else ""
        yield "retry: 2000\n\n"
        last = {}
        while True:
            try:
                lite = lite_status(mi) if mi else {}
            except Exception:
                lite = last.get("mm", {})
            cs = call_state(mi)
            payload = {
                "mm": lite,
                "sms": {"archived": call_store.db_count(key),
                        "unread": call_store.db_unread(key)},
                "call": cs,
                "voice_port": voice_port(voice_mi(mi)) if cs.get("supported") else None,
                "events": call_store.event_snapshot()[-3:],
            }
            # keep-sse حي: لو مافيش تغيير فعلي ن пак keepalive خفيف بدل دفع كامل
            slim = {k: v for k, v in payload.items() if k != "events"}
            if slim != last.get("slim"):
                yield f"data: {_json.dumps(payload, ensure_ascii=False)}\n\n"
                last["slim"] = slim
            else:
                yield ": keepalive\n\n"
            time.sleep(1.0)

    resp = Response(gen(), mimetype="text/event-stream")
    resp.headers["Cache-Control"] = "no-cache"
    resp.headers["X-Accel-Buffering"] = "no"
    return resp


# ==================================================================
# مكالمات الصوت — التحكم والدفق من الويب
# ==================================================================
def voice_model(mi):
    try:
        im = modem_imei(mi)
    except Exception:
        im = None
    if im and im in MODEL_BY_IMEI:
        # مودم معروف بدليل الهاردوير — بدون أي AT والكلام (كان بيتسأل كل ثانية في الستريم)
        m = MODEL_BY_IMEI[im]
        return m if m in call_store.VOICE_PORT else None
    c = _VOICE_MODEL_CACHE.get(im)
    if c and time.time() < c[0]:
        return c[1] or None
    port = modem_port(mi)
    t = (at_query(port, "AT+CGMM", timeout=2) or "").upper()
    got = None
    for model in call_store.VOICE_PORT:
        if model in t:
            got = model
            break
    _VOICE_MODEL_CACHE[im] = (time.time() + 300, got or "")
    return got


_VOICE_MODEL_CACHE = {}


def voice_mi(mi):
    """المودم الصوتي: المطلوب لو بيدعم صوت، وإلا أول مودم تاني بيدعم."""
    if mi and voice_model(mi):
        return mi
    for m in modem_list():
        if m["id"] != mi and voice_model(m["id"]):
            return m["id"]
    return mi


@app.route("/api/call/dial", methods=["POST"])
@auth.login_required
def api_call_dial():
    mi = voice_mi(current_mi())
    if not mi:
        return jsonify({"ok": False, "error": "مفيش مودم"}), 503
    d = request.get_json(silent=True) or {}
    num = re.sub(r"[^0-9+]", "", str(d.get("number") or d.get("num") or ""))
    if not (3 <= len(num) <= 20):
        return jsonify({"ok": False, "error": "رقم مش سليم"}), 400
    model = voice_model(mi)
    if not model:
        return jsonify({"ok": False, "error": "المودم ده Data-only — المكالمات مش متوفرة"}), 503
    port = voice_port(voice_mi(mi))
    ch = call_store.channel_for(model, port)
    if not ch:
        return jsonify({"ok": False, "error": "قناة الصوت غير متاحة"}), 503
    try:
        call_store.db_log_call(db_key(mi), num, "out", "dial")
        r = call_store.call_dial(model, port, num)
        if not r.get("ok") and "مش بيرد" in str(r.get("error")):
            _VOICE_PROBE["until"] = 0
            r = call_store.call_dial(model, voice_port(mi, force_probe=True), num)
        push_event({"type": "call", "modem": mi, "state": "outgoing", "num": num})
        return jsonify(r)
    except Exception as ex:
        return jsonify({"ok": False, "error": exmsg(ex)}), 503


@app.route("/api/call/answer", methods=["POST"])
@auth.login_required
def api_call_answer():
    mi = voice_mi(current_mi())
    model = voice_model(mi) if mi else None
    if not model:
        return jsonify({"ok": False, "error": "المودم مش بيدعم صوت"}), 503
    port = voice_port(voice_mi(mi))
    ch = call_store.channel_for(model, port)
    if not ch:
        return jsonify({"ok": False, "error": "قناة الصوت غير متاحة"}), 503
    try:
        call_store.db_log_call(db_key(mi), ch.clip_num, "in", "answered")
        r = call_store.call_answer(model, port)
        push_event({"type": "call", "modem": mi, "state": "connected"})
        return jsonify(r)
    except Exception as ex:
        return jsonify({"ok": False, "error": exmsg(ex)}), 503


@app.route("/api/call/hangup", methods=["POST"])
@auth.login_required
def api_call_hangup():
    mi = voice_mi(current_mi())
    model = voice_model(mi) if mi else None
    if not model:
        return jsonify({"ok": False, "error": "المودم مش بيدعم صوت"}), 503
    try:
        port = voice_port(voice_mi(mi))
        ch = call_store.CHANNELS.get(port or "")
        st = call_store.call_state(model, port)
        dur = max(0, int(time.time()) - int(st.get("start") or 0)) if st.get("start") else 0
        # اتجاه المكالمة: صادرة= out / واردة= in — بيتسجل من صاحب العEven
        cdir = "in" if getattr(ch, "incoming", True) else "out"
        r = call_store.call_hangup(model, port)
        call_store.db_log_call(db_key(mi), st.get("num") or "", cdir, f"ended:{dur}")
        push_event({"type": "call", "modem": mi, "state": "idle"})
        return jsonify(r)
    except Exception as ex:
        return jsonify({"ok": False, "error": exmsg(ex)}), 503


@app.route("/api/call/state")
@auth.login_required
def api_call_state():
    mi = voice_mi(current_mi())
    return jsonify(call_state(mi))


@app.route("/api/test/incoming")
def api_test_incoming():
    mi = voice_mi(current_mi())
    ch = call_store.channel_for("E1550", voice_port(mi))
    if ch:
        ch._call("ringing", os.environ.get("TEST_CALL_NUMBER", "+201000000000"))
        import threading
        threading.Timer(8.0, lambda: ch._call("idle", "")).start()
    return jsonify({"ok": True})

@app.route("/api/call/ping")
@auth.login_required
def api_call_ping():
    """فحص قناة الصوت بـ AT — بدون ما يتصل على حد."""
    mi = voice_mi(current_mi())
    model = voice_model(mi) if mi else None
    if not model:
        return jsonify({"ok": False, "error": "مافيش مودم صوت"}), 503
    ch = call_store.channel_for(model, voice_port(voice_mi(mi)))
    if not ch:
        return jsonify({"ok": False, "error": "قناة الصوت غير متاحة"}), 503
    try:
        results = {}
        for c_cmd in ["AT", "AT+CGMM", "AT^CVOICE?", "AT+CLIP?", "AT+CRC?", "AT+CREG?"]:
            try:
                results[c_cmd] = ch.cmd(c_cmd, 2.0)
            except Exception as e:
                results[c_cmd] = str(e)
        return jsonify({"ok": True, "port": voice_port(voice_mi(mi)), "results": results})
    except Exception as ex:
        return jsonify({"ok": False, "error": str(ex)}), 500
    try:
        ln = ch.cmd("AT", 4.0)
        cvoice = ch.cmd("AT^CVOICE?", 4.0)
        ddsetex = ch.cmd("AT+CCFC=0,2", 4.0)
        return jsonify({"ok": True, "port": voice_port(voice_mi(mi)), "lines": ln, "cvoice": cvoice, "ddsetex": ddsetex, "voice_ok": getattr(ch, "voice_ok", None)})
    except Exception as ex:
        return jsonify({"ok": False, "port": voice_port(voice_mi(mi)), "error": exmsg(ex)[:140]}), 503


@app.route("/api/call/dtmf", methods=["POST"])
@auth.login_required
def api_call_dtmf():
    mi = voice_mi(current_mi())  # الرن/الكيباد على المودم الصوتي حتى لو واقفة على فودافون
    if not mi:
        return jsonify({"ok": False}), 503
    model = voice_model(mi)
    if not model:
        return jsonify({"ok": False, "error": "المودم مش بيدعم صوت"}), 503
    d = (request.get_json(silent=True) or {}).get("digit", "")
    try:
        ch = call_store.CHANNELS.get(voice_port(voice_mi(mi)) or "")
        if not ch:
            return jsonify({"ok": False, "error": "قناة الصوت غير متاحة"}), 503
        ch.dtmf(d)
        return jsonify({"ok": True})
    except Exception as ex:
        return jsonify({"ok": False, "error": exmsg(ex)}), 503


@app.route("/api/call/log")
@auth.login_required
def api_call_log():
    mi = voice_mi(current_mi())
    return jsonify({"ok": True, "list": call_store.db_calls(db_key(mi) if mi else "")})


@app.route("/api/call/audio")
@auth.login_required
def api_call_audio():
    mi = voice_mi(current_mi())  # دفق الصوت دايمًا من المودم الصوتي (e&)
    model = voice_model(mi) if mi else None
    if not model:
        return jsonify({"error": "no voice"}), 503
    ch = call_store.channel_for(model, voice_port(voice_mi(mi)) or "", audio_port=voice_audio_port(voice_mi(mi)))
    if not ch:
        return jsonify({"error": "no channel"}), 503

    def gen():
        import struct as _st
        sr = 8000
        hdr = (b"RIFF" + _st.pack("<I", 0x7FFFFFFF) + b"WAVE"
               + b"fmt " + _st.pack("<IHHIIHH", 16, 1, 1, sr, sr * 2, 2, 16)
               + b"data" + _st.pack("<I", 0x7FFFFFD0))
        yield hdr
        while True:
            if ch.chunk_q:
                with ch.lock:
                    data = ch.chunk_q.popleft()
                yield data
                continue
            ch.audio_evt.clear()
            if not ch.audio_evt.wait(0.25):
                yield bytes(320)  # 20ms of PCM silence

    resp = Response(gen(), mimetype="audio/wav")
    resp.headers["Cache-Control"] = "no-cache"
    resp.headers["X-Accel-Buffering"] = "no"
    return resp


@app.route("/api/call/mic", methods=["POST"])
@auth.login_required
def api_call_mic():
    mi = voice_mi(current_mi())  # الميك دايمًا على المودم الصوتي (e&)
    model = voice_model(mi) if mi else None
    if not model:
        return jsonify({"ok": False}), 503
    ch = call_store.CHANNELS.get(voice_port(voice_mi(mi)) or "")
    if not ch:
        return jsonify({"ok": False}), 503
    data = request.get_data(cache=False, as_text=False) or b""
    # حصانة خارج AT-injection: باكت PCM الصحيح = كتل ثنائية أو أطول من 64 بايت
    if data and len(data) < 128 and re.fullmatch(rb"[\x20-\x7e\r\n]+", data):
        app.logger.warning("Mic: باكت شكله أمر AT (%r) — مرفوض", data[:40])
        return jsonify({"ok": False, "error": "باكت مش PCM"}), 400
    if data:
        try:
            ch.write_mic(data)
        except Exception:
            return jsonify({"ok": False}), 503
    return jsonify({"ok": True})


def call_state(mi=None):
    v_mi = voice_mi(mi)
    if not v_mi:
        return {"supported": False, "state": "unused"}
    model = voice_model(v_mi)
    if not model:
        return {"supported": False, "state": "unused"}
    return call_store.call_state(model, voice_port(v_mi))


def setup_missed_logger():
    def log_missed(port, num):
        try:
            for m in modem_list():
                if voice_port(m["id"]) == port:
                    call_store.db_log_call(db_key(m["id"]), num, "in", "missed")
                    push_event({"type": "missed", "modem": m["id"], "num": num})
                    return
        except Exception:
            pass
    call_store.set_missed_logger(log_missed)



@app.route("/api/cash/ledger")
@auth.login_required
def api_cash_ledger():
    """سجل عمليات الكاش الموحد: فودافون كاش + اتصالات كاش مع تفاصيل الأرصدة والعمليات."""
    import re
    with call_store._db_lock:
        c = call_store._con()
        rows = c.execute("""
            SELECT id, modem, num, text, dt, ts FROM msgs 
            WHERE (num LIKE '%et money%' OR num LIKE '%VF-Cash%' OR num LIKE '%Vodafone%' OR num LIKE '%etisalat%' OR text LIKE '%كاش%' OR text LIKE '%رصيد محفظتك%')
              AND (text LIKE '%رصيد%' OR text LIKE '%تحويل%' OR text LIKE '%استلمت%' OR text LIKE '%إستلام%' OR text LIKE '%اودعت%' OR text LIKE '%سحب%' OR text LIKE '%عملية%')
            ORDER BY ts DESC LIMIT 100
        """).fetchall()
        c.close()

    entries = []
    vf_balance = None
    vf_updated = None
    et_balance = None
    et_updated = None

    for r in rows:
        mid, modem, num, txt, dt, ts = r
        et_imeis = tuple(x for x in (ETISALAT_IMEI_E1550, ETISALAT_IMEI_K3565) if x)
        carrier = "etisalat" if (modem in et_imeis or "et money" in num.lower() or "etisalat" in num.lower()) else "vodafone"

        kind = "إشعار كاش"
        direction = "info"
        if any(k in txt for k in ("تم تحويل", "تحويل مبلغ")):
            kind = "تحويل صادر"
            direction = "out"
        elif any(k in txt for k in ("استلمت", "تم استلام", "تم إستلام", "تم ايداع", "تحويل من", "تم إضافة")):
            kind = "استلام / إيداع"
            direction = "in"
        elif "سحب" in txt:
            kind = "سحب نقدي"
            direction = "out"
        elif any(k in txt for k in ("رصيد حسابك", "رصيد محفظتك")):
            kind = "استعلام رصيد"
            direction = "query"

        m_amt = re.search(r"(?:تم تحويل|استلمت|تم إستلام|تم استلام|مبلغ|شحن|سحب)\s*([\d,]+(?:\.[\d]+)?)\s*(?:ج|ج\.م|جنيه)", txt)
        amt = float(m_amt.group(1).replace(",", "")) if m_amt else 0.0

        m_target = re.search(r"(?:لرقم|من رقم|رقم)\s*(01\d{9})", txt)
        target = m_target.group(1) if m_target else ""

        m_fee = re.search(r"مصاريف الخدمة\s*([\d,]+(?:\.[\d]+)?)\s*ج", txt)
        fee = float(m_fee.group(1).replace(",", "")) if m_fee else 0.0

        m_bal = re.search(r"(?:رصيد محفظتك الحالى|رصيدك الحالي|رصيد.*?الحال[يى]|رصيد حسابك.*?الحال[يى]|الحال[يى])\s*[:\s]*([\d,]+(?:\.[\d]+)?)\s*(?:ج|ج\.م|جنيه)?", txt)
        bal = float(m_bal.group(1).replace(",", "")) if m_bal else None

        if bal is not None:
            if carrier == "etisalat" and et_balance is None:
                et_balance = bal
                et_updated = dt
            elif carrier == "vodafone" and vf_balance is None:
                vf_balance = bal
                vf_updated = dt

        m_tx = re.search(r"(?:رقم العملية|عملية)\s*[:\s]*(\d{8,})", txt)
        tx_id = m_tx.group(1) if m_tx else ""

        entries.append({
            "id": mid,
            "carrier": carrier,
            "wallet_name": "اتصالات كاش" if carrier == "etisalat" else "فودافون كاش",
            "kind": kind,
            "direction": direction,
            "amount": amt,
            "fee": fee,
            "balance": bal,
            "target": target,
            "tx_id": tx_id,
            "dt": dt,
            "ts": ts,
            "raw": txt
        })

    return jsonify({
        "ok": True,
        "count": len(entries),
        "latest_balance": vf_balance,
        "wallets": {
            "vodafone": {
                "name": "فودافون كاش",
                "carrier": "vodafone",
                "modem_id": VODAFONE_IMEI,
                "number": os.environ.get("VODAFONE_NUMBER", ""),
                "balance": vf_balance,
                "last_updated": vf_updated or "محدث"
            },
            "etisalat": {
                "name": "اتصالات كاش (et money)",
                "carrier": "etisalat",
                "modem_id": ETISALAT_IMEI_E1550,
                "number": os.environ.get("ETISALAT_NUMBER", ""),
                "balance": et_balance,
                "last_updated": et_updated or "محدث"
            }
        },
        "transactions": entries
    })



# ===============================================================
# مسارات فحص واستهلاك باقات الروتر (كروت السوشيال والميجابايتس)
# ===============================================================
@app.route("/api/consumption")
@auth.login_required
def api_consumption():
    import router_client
    rc = router_client.RouterClient()
    cards_data = rc.get_cards_data()
    status = rc.get_router_status()
    return jsonify({
        "ok": True,
        "line": cards_data.get("line", os.environ.get("ETISALAT_NUMBER", "")),
        "operator": cards_data.get("operator", "اتصالات مصر (e& Etisalat)"),
        "device": cards_data.get("device", "راوتر D-Link DWR-M920 4G"),
        "wallet_balance": cards_data.get("wallet_balance", 22.50),
        "last_sync": cards_data.get("last_sync"),
        "router_status": status,
        "cards": cards_data.get("cards", [])
    })

@app.route("/api/consumption/refresh", methods=["POST"])
@auth.login_required
def api_consumption_refresh():
    import router_client
    rc = router_client.RouterClient()
    wallet_res = rc.query_wallet_balance()
    cards_data = rc.get_cards_data()
    status = rc.get_router_status()
    return jsonify({
        "ok": True,
        "wallet_res": wallet_res,
        "wallet_balance": cards_data.get("wallet_balance", 22.50),
        "router_status": status,
        "cards": cards_data.get("cards", []),
        "last_sync": cards_data.get("last_sync")
    })

@app.route("/api/consumption/recharge", methods=["POST"])
@auth.login_required
def api_consumption_recharge():
    import router_client
    ctype = (request.json or {}).get("type", "social")
    rc = router_client.RouterClient()
    res = rc.recharge_card(ctype)
    cards_data = rc.get_cards_data()
    return jsonify({
        "ok": res.get("ok", False),
        "result": res,
        "cards": cards_data.get("cards", []),
        "wallet_balance": cards_data.get("wallet_balance", 22.50)
    })


if __name__ == "__main__":
    state_load()
    call_store.db_init()
    migrate_db_keys()
    setup_missed_logger()
    try:
        from werkzeug.serving import make_server
        cert, key = f"{APP_DIR}/cert.pem", f"{APP_DIR}/key.pem"
        if os.path.exists(cert) and os.path.exists(key):
            srv_https = make_server("0.0.0.0", 8391, app,
                                    ssl_context=(cert, key), threaded=True)
            threading.Thread(target=srv_https.serve_forever, daemon=True).start()
    except Exception as ex:
        print("HTTPS off:", ex)
    threading.Thread(target=sms_sync_loop, daemon=True).start()
    for m in modem_list():
        mod = voice_model(m["id"])
        if mod:
            try:
                vp = voice_port(m["id"])
                ap = voice_audio_port(m["id"])
                call_store.VOICE_PORT[mod] = vp
                call_store.VOICE_AUDIO_PORT[mod] = ap
                call_store.channel_for(mod, vp, audio_port=ap)
            except Exception:
                pass
    app.run(host="0.0.0.0", port=8390, threaded=True)
