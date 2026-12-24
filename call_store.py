import collections
import os
import re
import sqlite3
import threading
import time
import termios

APP_DIR = os.environ.get("MW_DIR", os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = f"{APP_DIR}/data"
DB_PATH = f"{DATA_DIR}/sms.db"

_db_lock = threading.Lock()


def _con():
    c = sqlite3.connect(DB_PATH, timeout=10)
    c.execute("PRAGMA journal_mode=WAL")
    return c


def db_init():
    os.makedirs(DATA_DIR, exist_ok=True)
    with _db_lock:
        c = _con()
        c.execute(
            "CREATE TABLE IF NOT EXISTS msgs("
            "id INTEGER PRIMARY KEY AUTOINCREMENT,"
            "modem TEXT NOT NULL, num TEXT NOT NULL, text TEXT NOT NULL,"
            "dt TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'Unread',"
            "ts INTEGER NOT NULL,"
            "UNIQUE(modem, num, dt, text))")
        c.execute(
            "CREATE TABLE IF NOT EXISTS calls("
            "id INTEGER PRIMARY KEY AUTOINCREMENT,"
            "modem TEXT NOT NULL, num TEXT NOT NULL,"
            "dir TEXT NOT NULL, kind TEXT NOT NULL, ts INTEGER NOT NULL)")
        c.commit()
        c.close()


def db_store(modem, items):
    ts = int(time.time())
    with _db_lock:
        c = _con()
        added = 0
        for it in items:
            cur = c.execute(
                "INSERT OR IGNORE INTO msgs(modem,num,text,dt,state,ts)"
                " VALUES(?,?,?,?,?,?)",
                (modem, it["num"], it["text"], it["dt"], it["state"], ts))
            added += cur.rowcount
        c.commit()
        c.close()
    return added


def db_list(modem=None, unread_only=False):
    with _db_lock:
        c = _con()
        if modem and modem != "all":
            sql = "SELECT id,num,text,dt,state FROM msgs WHERE modem=?"
            params = (modem,)
        else:
            sql = "SELECT id,num,text,dt,state FROM msgs WHERE 1=1"
            params = ()
        if unread_only:
            sql += " AND state!='Read'"
        sql += " ORDER BY id DESC LIMIT 500"
        rows = c.execute(sql, params).fetchall()
        c.close()
    return [{"id": f"db-{r[0]}", "num": r[1], "text": r[2], "dt": r[3],
             "state": r[4], "locations": [], "folder": -1} for r in rows]


def db_unread(modem):
    with _db_lock:
        c = _con()
        n = c.execute("SELECT COUNT(*) FROM msgs WHERE modem=? AND state!='Read'",
                      (modem,)).fetchone()[0]
        c.close()
    return n


def db_count(modem):
    with _db_lock:
        c = _con()
        if modem and modem != "all":
            n = c.execute("SELECT COUNT(*) FROM msgs WHERE modem=?",
                          (modem,)).fetchone()[0]
        else:
            n = c.execute("SELECT COUNT(*) FROM msgs").fetchone()[0]
        c.close()
    return n

def db_count_all():
    return db_count("all")


def db_mark_read(modem, ids):
    try:
        clean = tuple(int(str(i)[3:]) for i in ids if str(i).startswith("db-"))
    except (ValueError, TypeError):
        return 0
    if not clean:
        return 0
    if len(clean) > 500:
        clean = clean[:500]
    with _db_lock:
        c = _con()
        cur = c.execute(
            "UPDATE msgs SET state='Read' WHERE modem=? AND id IN "
            + "(" + ",".join("?" * len(clean)) + ")", (modem,) + clean)
        c.commit()
        c.close()
        return cur.rowcount


def db_log_call(modem, num, direction, kind):
    with _db_lock:
        c = _con()
        c.execute("INSERT INTO calls(modem,num,dir,kind,ts) VALUES(?,?,?,?,?)",
                  (modem, num, direction, kind, int(time.time())))
        c.commit()
        c.close()


def db_calls(modem, limit=50):
    with _db_lock:
        c = _con()
        rows = c.execute(
            "SELECT id,num,dir,kind,ts FROM calls WHERE modem=?"
            " ORDER BY id DESC LIMIT ?", (modem, limit)).fetchall()
        c.close()
    return [{"id": r[0], "num": r[1], "dir": r[2], "kind": r[3], "ts": r[4]}
            for r in rows]


# ==================================================================
VOICE_PORT = {}
VOICE_AUDIO_PORT = {}


def _raw(fd):
    a = termios.tcgetattr(fd)
    a[0] = 0
    a[1] = 0
    a[2] = termios.CS8 | termios.CLOCAL | termios.CREAD
    a[3] = 0
    a[4] = termios.B115200
    a[5] = termios.B115200
    termios.tcsetattr(fd, termios.TCSANOW, a)


USSD_LOCK = threading.Lock()


def _gsm7_unpack(hexs):
    """فك حزم GSM 7-bit (مثل AA1CED36) إلى نص."""
    try:
        bits = ""
        out = []
        for c in bytes.fromhex(hexs):
            bits += format(c, "08b")[::-1]  # LSB أولًا
        for i in range(0, len(bits) - len(bits) % 7, 7):
            v = int(bits[i:i + 7][::-1], 2) & 0x7F
            if v == 13:  # CR
                out.append("\n")
            else:
                try:
                    out.append(bytes([v]).decode("gsm0338"))
                except (LookupError, UnicodeDecodeError, ValueError):
                    out.append(bytes([v]).decode("latin-1"))
        return "".join(out).strip()
    except Exception:
        return ""



def _gsm7_pack(s):
    """تحزيم كود USSD بصيغة GSM 7-bit لمودمات هواوي (مثل E1550)."""
    try:
        out = bytearray()
        shift = 0
        prev = 0
        for c in s:
            val = ord(c) & 0x7F
            if shift == 0:
                prev = val
            else:
                out.append(((val << (8 - shift)) | prev) & 0xFF)
                prev = val >> shift
            shift = (shift + 1) % 8
            if shift == 0:
                prev = 0
        if shift != 0:
            out.append(prev)
        return bytes(out).hex().upper()
    except Exception:
        return s


def decode_ussd(body):
    """فك تشفير رد USSD: نص عربي UCS2 أو GSM7 hex أو نص عادي."""
    b = (body or "").strip()
    if not b:
        return ""
    if re.fullmatch(r"[0-9A-Fa-f]{8,}", b) and len(b) % 4 == 0:
        try:
            t = bytes.fromhex(b).decode("utf-16-be").strip("\x00").strip()
            # لو الرد فيه حروف عربية حقيقية يبقى UCS2 أكيد
            if any("\u0600" <= ch <= "\u06ff" for ch in t):
                return t
        except Exception:
            pass
        u = _gsm7_unpack(b)
        if u and not any(ord(ch) > 127 for ch in u):
            return u
        try:
            return bytes.fromhex(b).decode("utf-16-be").strip("\x00").strip()
        except Exception:
            pass
    u = _gsm7_unpack(b)
    return u or b
def _decode_ussd(body):
    return decode_ussd(body)


def ussd_cancel(port):
    """إنهاء جلسة USSD المفتوحة."""
    fd = os.open(f"/dev/{port}", os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
    try:
        _raw(fd)
        os.write(fd, b"AT+CUSD=2\r")
        time.sleep(0.5)
        try:
            os.read(fd, 1024)
        except BlockingIOError:
            pass
        return True
    finally:
        os.close(fd)


def parse_ussd_reply(body, dcs=None, typ=None):
    """يرجع {text, kind, options} من رد USSD (بعد فك التشفير)."""
    text = decode_ussd(body)
    opts = []
    for ln in re.split(r"[\n\r]+", text or ""):
        m = re.match(r"\s*(\d{1,2})\s*[\.\)\-–:،]\s*(.{1,60})", ln.strip())
        if m:
            opts.append({"k": m.group(1), "label": m.group(2).strip()})
    kind = "menu" if (str(typ) == "1" or opts) else "final"
    return {"text": text, "kind": kind, "options": opts}


def ussd_raw(port, code, timeout=40.0, on_meta=None):
    """استعلام USSD مباشر AT+CUSD على البورت بسطور raw — بدون gammu CLI."""
    if port in CHANNELS and CHANNELS[port].call != "unused":
        raise RuntimeError("المنفذ ده مشغول بمكالمة — انهي المكالمة الأول")
    with USSD_LOCK:
        deadline = time.monotonic() + 14
        while not port_take(port, timeout + 5):
            if time.monotonic() > deadline:
                raise RuntimeError("البورت مشغول — جرب تاني بعد ثواني")
            time.sleep(0.4)
        try:
            return _ussd_raw_inner(port, code, timeout, on_meta)
        finally:
            port_release(port)


def _ussd_raw_inner(port, code, timeout, on_meta=None):
    fd = os.open(f"/dev/{port}", os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
    try:
        _raw(fd)
        while True:
            try:
                os.read(fd, 4096)
            except BlockingIOError:
                break
        os.write(fd, ('AT+CUSD=1,"' + code + '",15\r').encode())
        buf = b""
        t0 = time.monotonic()
        cusd = None
        meta = None
        while time.monotonic() - t0 < timeout:
            try:
                chunk = os.read(fd, 4096)
                if chunk:
                    buf += chunk
            except BlockingIOError:
                time.sleep(0.05)
            except OSError:
                break
            s = buf.decode("utf-8", "replace")
            hits = re.findall(r"\+CUSD:\s*(\d+)\s*(?:,\s*\"([^\"]*)\")?", s)
            for typ, body in hits:
                if body is None:
                    continue
                if body.strip() or (not body and typ in ("2", "4")):
                    cusd = body
                    meta = (typ, None)
                    break
            if cusd is not None:
                time.sleep(1.2)
                extra = buf.decode("utf-8", "replace")
                m = re.search(r"\+CUSD:\s*(\d+)\s*(?:,\s*\"([^\"]*)\"\s*),?\s*(\d+)?", extra)
                if m:
                    meta = (m.group(1), m.group(3))
                    if m.group(2) is not None:
                        cusd = m.group(2)
                if on_meta:
                    try:
                        on_meta(cusd, meta)
                    except Exception:
                        pass
                if not (meta and str(meta[0]) == "1"):
                    try:
                        os.write(fd, b"AT+CUSD=2\r")
                        time.sleep(0.3)
                        os.read(fd, 1024)
                    except OSError:
                        pass
                return cusd, meta
        return "", None
    finally:
        try:
            termios.tcdrain(fd)
        except Exception:
            pass
        os.close(fd)


_PORT_GRAB = {}
_GRAB_LOCK = threading.Lock()


def port_busy(port):
    with _GRAB_LOCK:
        until = _PORT_GRAB.get(port)
        return until is not None and until > time.monotonic()


def port_take(port, secs):
    with _GRAB_LOCK:
        now = time.monotonic()
        until = _PORT_GRAB.get(port)
        if until and until > now:
            return False
        _PORT_GRAB[port] = now + secs
        return True


def port_release(port):
    with _GRAB_LOCK:
        _PORT_GRAB.pop(port, None)


class VoiceChannel:
    """قناة صوت ثنائية المنفذ للـ Huawei E1550:
    - ctrl_port (ttyUSB0): قناة أوامر AT والتحكم ورصد CLCC/RING/CLIP/URC.
    - audio_port (ttyUSB1): قناة دفق الصوت الرقمي المباشر PCM 8000Hz 16-bit mono.
    """

    def __init__(self, port, audio_port=None):
        self.port = port
        self.audio_port = audio_port or VOICE_AUDIO_PORT.get("E1550")
        self.fd = None
        self.audio_fd = None
        self.lock = threading.Lock()
        self.write_lock = threading.Lock()
        self.audio_write_lock = threading.Lock()
        self.call = "unused"
        self.num = ""
        self.clip_num = ""
        self.cusd = None
        self.cusd_evt = threading.Event()
        self.con_at = 0
        self.ready = threading.Event()
        self.audio_evt = threading.Event()
        self.chunk_q = collections.deque(maxlen=40)
        self.listeners = set()
        self.pending = {}
        self.pend_lock = threading.Lock()
        self.reader = None
        self.audio_reader = None
        self.active_until = 0
        self.incoming = True
        self.clcc_stop = None
        self._clcc_th = None
        self._bg_th = None
        self.running = True

    # ---------- متابعة حالة المكالمة بـ AT+CLCC ----------
    def start_clcc(self):
        if self._clcc_th and self._clcc_th.is_alive():
            if self.clcc_stop:
                self.clcc_stop.clear()
            return
        self.clcc_stop = threading.Event()
        self._clcc_th = threading.Thread(target=self._clcc_loop, daemon=True)
        self._clcc_th.start()

    def stop_clcc(self):
        ev = self.clcc_stop
        if ev:
            ev.set()

    def _clcc_loop(self):
        empties = 0
        while not self.clcc_stop.is_set():
            if self.call in ("idle", "unused"):
                empties += 1
                if empties >= 6:
                    return
            try:
                lines = self.cmd("AT+CLCC", tmo=3.0)
            except Exception:
                self.clcc_stop.wait(1.5)
                continue
            cls = [l for l in lines if l.startswith("+CLCC")]
            if cls:
                empties = 0
                for l in cls:
                    m = re.match(r"\+CLCC:\s*(\d+)\s*,\s*([01])\s*,\s*(\d)", l)
                    if not m:
                        continue
                    _idx, _dir, stat = int(m.group(1)), int(m.group(2)), int(m.group(3))
                    nm = re.search(r'"([^"]*)"', l)
                    num = re.sub(r"[^0-9+]", "", nm.group(1)) if nm else ""
                    if _dir == 1 and stat in (4, 5):
                        self.clip_num = num
                        self._call("ringing", num)
                    elif stat == 0:
                        self.con_at = self.con_at or int(time.time())
                        self._call("connected", num)
                    elif stat in (2, 3):
                        self._call("outgoing", num)
            else:
                empties += 1
                if empties >= 2 and self.call not in ("idle", "unused"):
                    if self.call == "ringing" and (self.clip_num or self.num):
                        _note_missed(self.port, self.clip_num or self.num)
                    self._call("idle", "")
                    self.num = ""
                    self.clip_num = ""
                    return
            self.clcc_stop.wait(1.5)

    def _bg_clcc_loop(self):
        """فاحص خلفي دوري — يكتشف المكالمات الواردة فورًا بـ AT+CLCC حتى لو الشبكة ما بعتتش RING."""
        while self.running:
            if getattr(self, "ussd_active", False):
                time.sleep(0.5)
                continue
            try:
                if self.call in ("idle", "unused"):
                    lines = self.cmd("AT+CLCC", tmo=1.5)
                    cls = [l for l in lines if l.startswith("+CLCC")]
                    for l in cls:
                        m = re.match(r"\+CLCC:\s*(\d+)\s*,\s*([01])\s*,\s*(\d)", l)
                        if not m:
                            continue
                        _idx, _dir, stat = int(m.group(1)), int(m.group(2)), int(m.group(3))
                        nm = re.search(r'"([^"]*)"', l)
                        num = re.sub(r"[^0-9+]", "", nm.group(1)) if nm else ""
                        if _dir == 1 and stat in (4, 5):  # Incoming or Waiting
                            print(f"[CLCC BG POLL] INCOMING CALL DETECTED: num={num} stat={stat}", flush=True)
                            self.clip_num = num or self.clip_num
                            self.num = self.clip_num or self.num
                            self._call("ringing", self.clip_num)
                            self.start_clcc()
                            break
            except Exception:
                pass
            time.sleep(2.0)

    def _open(self):
        devpath = f"/dev/{self.port}"
        try:
            st = os.stat(devpath)
        except OSError:
            return False
        if self.fd is not None:
            try:
                fst = os.fstat(self.fd)
                if (fst.st_dev, fst.st_ino) == (st.st_dev, st.st_ino):
                    return True
            except OSError:
                pass
            self.fd = None
        try:
            self.fd = os.open(devpath, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
            _raw(self.fd)
            try:
                termios.tcflush(self.fd, termios.TCIFLUSH)
            except Exception:
                pass
            return True
        except OSError:
            return False

    def _open_audio(self):
        devpath = f"/dev/{self.audio_port}"
        try:
            st = os.stat(devpath)
        except OSError:
            return False
        if self.audio_fd is not None:
            try:
                fst = os.fstat(self.audio_fd)
                if (fst.st_dev, fst.st_ino) == (st.st_dev, st.st_ino):
                    return True
            except OSError:
                pass
            self.audio_fd = None
        try:
            self.audio_fd = os.open(devpath, os.O_RDWR | os.O_NOCTTY)
            a = termios.tcgetattr(self.audio_fd)
            a[0] = 0
            a[1] = 0
            a[2] = termios.B115200 | termios.CS8 | termios.CREAD
            a[3] = 0
            a[6][termios.VMIN] = 160
            a[6][termios.VTIME] = 1
            termios.tcsetattr(self.audio_fd, termios.TCSANOW, a)
            try:
                termios.tcflush(self.audio_fd, termios.TCIOFLUSH)
            except Exception:
                pass
            return True
        except OSError:
            return False

    def _write(self, data):
        if not self._open():
            raise OSError(f"مفيش قناة على {self.port}")
        with self.write_lock:
            payload = data if isinstance(data, bytes) else (data + "\r").encode()
            os.write(self.fd, payload)

    def write_mic(self, data):
        """كتابة بايتات الميكروفون إلى قناة الصوت التابعة للمودم بدقة 320 بايت (20ms) لكل دفعة."""
        if not data or not self._open_audio():
            return
        with self.audio_write_lock:
            try:
                # كتابة البايتات كاملة دون تقطيع عشوائي
                view = memoryview(data)
                total = len(view)
                sent = 0
                while sent < total:
                    n = os.write(self.audio_fd, view[sent:])
                    if n <= 0:
                        break
                    sent += n
            except Exception:
                pass

    def cmd(self, at, tmo=2.0):
        deadline = time.monotonic() + 14
        while not port_take(self.port, tmo + 1.5):
            if time.monotonic() > deadline:
                raise RuntimeError("بورت الصوت مشغول (مزامنة) — جرب بعد ثواني")
            time.sleep(0.4)
        self.active_until = max(self.active_until, time.time() + tmo + 1.5)
        done = threading.Event()
        rec = {"ev": done, "lines": []}
        key = id(rec)
        with self.pend_lock:
            self.pending[key] = rec
        try:
            self._write(at)
            done.wait(tmo)
        finally:
            with self.pend_lock:
                self.pending.pop(key, None)
            port_release(self.port)
        if not rec["lines"]:
            raise TimeoutError(f"{at} — المودم مش بيرد")
        return rec["lines"]

    def setup(self):
        try:
            try:
                self.cmd("AT^PORTSEL=0", 2.0)
            except Exception:
                pass
            try:
                self.cmd("AT^CURC=1", 2.0)
            except Exception:
                pass
            try:
                self.cmd("AT+CLIP=1", 2.0)
            except Exception:
                pass
            try:
                self.cmd("AT+CRC=1", 2.0)
            except Exception:
                pass
            ln = self.cmd("AT^CVOICE?", 3.0)
            v = next((x for x in ln if x.lower().startswith("^cvoice:")), "")
            self.voice_ok = bool(re.match(r"\^?cvoice:0,\s*8000", v, re.I))
            self._open_audio()
            return self.voice_ok
        except Exception:
            self.voice_ok = False
            return False

    def dtmf(self, digit):
        if self.call != "connected":
            raise RuntimeError("مفيش مكالمة شغالة")
        d = str(digit).strip()[:1]
        if d not in "0123456789*#ABCD":
            raise RuntimeError("رقم مش سليم")
        self.cmd("AT+VTS=" + d, 4.0)
        return True

    def ussd(self, code, timeout=40.0):
        if self.call not in ("unused", "idle"):
            raise RuntimeError("المودم مشغول بمكالمة — انهيها الأول")
        self.ussd_active = True
        try:
            self.cusd_evt.clear()
            self.cusd = None
            raw = (code or "").strip()
            send_code = _gsm7_pack(raw)
            try:
                self.cmd('AT+CUSD=1,"' + send_code + '",15', tmo=3.0)
            except TimeoutError:
                pass
            self.cusd_evt.wait(timeout)
            typ = (self.cusd or ("", ""))[0]
            body = (self.cusd or ("", ""))[1]
            return body, (typ, None)
        finally:
            self.ussd_active = False

    def start(self):
        if not (self.reader and self.reader.is_alive()):
            self.ready.clear()
            self.reader = threading.Thread(target=self.loop, daemon=True)
            self.reader.start()
        if not (self.audio_reader and self.audio_reader.is_alive()):
            self.audio_reader = threading.Thread(target=self._audio_loop, daemon=True)
            self.audio_reader.start()
        if not (self._bg_th and self._bg_th.is_alive()):
            self._bg_th = threading.Thread(target=self._bg_clcc_loop, daemon=True)
            self._bg_th.start()

    def loop(self):
        buf = b""
        while self.running:
            if not self._open():
                self.ready.clear()
                time.sleep(1)
                continue
            try:
                chunk = os.read(self.fd, 2048)
            except BlockingIOError:
                self.ready.set()
                time.sleep(0.02)
                continue
            except OSError:
                self.fd = None
                continue
            if not chunk:
                time.sleep(0.02)
                continue
            buf += chunk
            while b"\n" in buf or b"\r" in buf:
                m = re.search(rb"[\r\n]+", buf)
                if not m:
                    break
                line_bytes = buf[:m.start()]
                buf = buf[m.end():]
                line_text = line_bytes.decode(errors="replace").strip()
                if line_text:
                    self._on_line(line_text)

    def _audio_loop(self):
        while self.running:
            if self.call in ("outgoing", "ringing", "connected"):
                if not self._open_audio():
                    time.sleep(0.05)
                    continue
                try:
                    chunk = os.read(self.audio_fd, 640)
                    if chunk:
                        with self.lock:
                            self.chunk_q.append(chunk)
                        self.audio_evt.set()
                        for ev in list(self.listeners):
                            ev.set()
                except OSError:
                    self.audio_fd = None
                    time.sleep(0.05)
            else:
                if self.chunk_q:
                    with self.lock:
                        self.chunk_q.clear()
                time.sleep(0.05)

    def _on_line(self, s):
        if not s:
            return
        print(f"[VOICE {self.port}] {s}", flush=True)
        up = s.upper()
        cusd = re.search(r'\+CUSD:\s*(\d+)(?:,\s*"([^"]*)")?', s, re.I | re.S)
        if cusd:
            self.cusd = (cusd.group(1), cusd.group(2) or "")
            self.cusd_evt.set()
            self._event(type="cusd", body=self.cusd[1])
        hit = any(
            up.startswith(p) for p in
            ("OK", "ERROR", "RING", "+CRING", "^DSCI", "NO CARRIER", "BUSY", "NO ANSWER",
             "^CEND", "AT", "^CVOICE", "^DDSETEX", "^CLIP", "^ORIG", "^CONN",
             "^CCWA", "+CLIP"))
        with self.pend_lock:
            for rec in self.pending.values():
                rec["lines"].append(s)
                if hit and (up == "OK" or "ERROR" in up or up in
                            ("NO CARRIER", "BUSY", "NO ANSWER", "^CEND")):
                    rec["ev"].set()
        if hit:
            if any(up.startswith(p) for p in ("RING", "+CRING", "^DSCI")):
                self.start_clcc()
                self._call("ringing", self.clip_num or self.num)
            elif up.startswith("^CLIP") or up.startswith("+CLIP"):
                m = re.search(r'"([^"]+)"', s)
                if m:
                    self.clip_num = re.sub(r"[^0-9+]", "", m.group(1))
                    self.num = self.clip_num or self.num
                    self.start_clcc()
                    self._call("ringing", self.clip_num)
            elif up.startswith("^ORIG"):
                self.start_clcc()
                self._call("outgoing", "")
            elif up.startswith("^CONN"):
                self.start_clcc()
                self._call("connected", "")
            elif any(up.startswith(p) for p in ("NO CARRIER", "NO ANSWER", "BUSY", "^CEND")):
                if self.call == "ringing" and (self.clip_num or self.num):
                    _note_missed(self.port, self.clip_num or self.num)
                self.stop_clcc()
                self._call("idle", "")
                self.num = ""
                self.clip_num = ""

    def _call(self, st, num):
        print(f"[VOICE {self.port} CALL_STATE] st={st} num={num} (was: {self.call})", flush=True)
        changed = (self.call != st) or (bool(num) and num != self.num)
        if st == "connected" and self.call != st:
            self.con_at = int(time.time())
        elif st in ("idle",) or st != "connected":
            pass
        self.call = st
        if st != "idle":
            self.num = num or self.num
        else:
            self.num = ""
            self.con_at = 0
        if changed:
            self._event(call=st, num=self.clip_num or self.num)

    def _event(self, **kw):
        for ev in list(self.listeners):
            ev.kw = kw
            ev.set()
        AUDIO_EVENTS.append(kw)
        while len(AUDIO_EVENTS) > 16:
            AUDIO_EVENTS.pop(0)


AUDIO_EVENTS = []


MISSED_CALLBACK = None


def set_missed_logger(fn):
    global MISSED_CALLBACK
    MISSED_CALLBACK = fn


def _note_missed(port, num):
    try:
        if MISSED_CALLBACK and num:
            MISSED_CALLBACK(port, num)
    except Exception:
        pass


def voice_busy_for(port):
    try:
        return any(ch.port == port and (ch.call not in ("idle", "unused")
                                        or time.time() < ch.active_until)
                   for ch in CHANNELS.values()) or port_busy(port)
    except Exception:
        return False


def event_snapshot():
    return AUDIO_EVENTS[-8:]


CHANNELS: dict[str, VoiceChannel] = {}
CH_LOCK = threading.Lock()


def channel_for(model, port, fresh_setup=None, audio_port=None):
    port = port or VOICE_PORT.get(model)
    if not port:
        return None
    audio_port = audio_port or VOICE_AUDIO_PORT.get(model)
    with CH_LOCK:
        ch = CHANNELS.get(port)
        if ch is None:
            ch = VoiceChannel(port, audio_port=audio_port)
            CHANNELS[port] = ch
            fresh_setup = True if fresh_setup is None else fresh_setup
        elif fresh_setup is None:
            fresh_setup = False
        ch.start()
        if fresh_setup:
            try:
                ch.setup()
            except Exception:
                pass
        return ch


def call_dial(model, port, num):
    ch = channel_for(model, port)
    if not ch:
        return {"ok": False, "error": "المودم مش بيدعم صوت"}
    try:
        ch.num = num
        ch.clip_num = ""
        ch.incoming = False
        with ch.lock:
            ch.chunk_q.clear()
        ch._call("outgoing", num)
        ch.cmd(f"ATD{num};", 4.0)
        try:
            ch.cmd("AT^DDSETEX=2", 3.0)
        except Exception:
            pass
        ch.start_clcc()
        return {"ok": True, "state": "outgoing", "num": num}
    except Exception as ex:
        ch.stop_clcc()
        ch._call("idle", "")
        return {"ok": False, "error": str(ex)}


def call_answer(model, port):
    ch = channel_for(model, port)
    if not ch:
        return {"ok": False, "error": "المودم مش بيدعم صوت"}
    try:
        with ch.lock:
            ch.chunk_q.clear()
        ch.cmd("ATA", 4.0)
        try:
            ch.cmd("AT^DDSETEX=2", 3.0)
        except Exception:
            pass
        ch.incoming = True
        ch._call("connected", ch.clip_num or ch.num or "")
        ch.start_clcc()
        return {"ok": True, "state": "connected"}
    except Exception as ex:
        return {"ok": False, "error": str(ex)}


def call_hangup(model, port):
    ch = channel_for(model, port)
    if not ch:
        return {"ok": False, "error": "المودم مش بيدعم صوت"}
    try:
        try:
            ch.cmd("AT+CHUP", 3.0)
        except Exception:
            try:
                ch.cmd("ATH", 3.0)
            except Exception:
                pass
        try:
            ch.cmd("AT^DDSETEX=0", 2.0)
        except Exception:
            pass
        ch.stop_clcc()
        ch._call("idle", "")
        with ch.lock:
            ch.chunk_q.clear()
        return {"ok": True, "state": "idle"}
    except Exception as ex:
        ch.stop_clcc()
        ch._call("idle", "")
        with ch.lock:
            ch.chunk_q.clear()
        return {"ok": False, "error": str(ex)}


def call_state(model, port=None):
    try:
        ch = None
        if port and port in CHANNELS:
            ch = CHANNELS[port]
        elif CHANNELS:
            ch = next(iter(CHANNELS.values()))
        elif port or model:
            ch = CHANNELS.get(port or VOICE_PORT.get(model))
    except (KeyError, TypeError):
        return {"supported": False, "state": "unused"}
    if not ch:
        return {"supported": False, "state": "unused"}
    return {"supported": True, "state": ch.call, "num": ch.clip_num or ch.num,
            "start": ch.con_at}
