# -*- coding: utf-8 -*-
import datetime
import hashlib
import hmac
import json
import os
import re
import time
import requests

DATA_DIR = os.path.join(os.environ.get("MW_DIR", os.path.dirname(os.path.abspath(__file__))), "data")
CARDS_FILE = os.path.join(DATA_DIR, "cards.json")

class RouterClient:
    def __init__(self, host=None, username=None, password=None, pin=None):
        self.host = (host or os.environ.get("ROUTER_HOST", "http://192.168.0.1")).rstrip("/")
        self.username = username or os.environ.get("ROUTER_USER", "admin")
        self.password = password if password is not None else os.environ.get("ROUTER_PASS", "")
        self.pin = pin if pin else os.environ.get("ETISALAT_CASH_PIN", "")

    def get_session(self):
        s = requests.Session()
        s.timeout = 7.0
        try:
            kd = s.post(f"{self.host}/boafrm/formLoginKey", data={"username": self.username}).json()
            priv = hmac.new((kd["PublicKey"] + self.password).encode(), kd["Challenge"].encode(), hashlib.md5).hexdigest().upper()
            login_pwd = hmac.new(priv.encode(), kd["Challenge"].encode(), hashlib.md5).hexdigest().upper()
            s.post(f"{self.host}/boafrm/formLoginSetup", data={"username": self.username, "password": login_pwd})
            return s
        except Exception:
            return None

    def get_router_traffic_bytes(self, s=None):
        sess = s or self.get_session()
        if not sess:
            return None
        try:
            r = sess.get(f"{self.host}/stats.htm")
            m_tx = re.search(r'var lteTx="(\d+)";', r.text)
            m_rx = re.search(r'var lteRx="(\d+)";', r.text)
            if m_tx and m_rx:
                return int(m_tx.group(1)) + int(m_rx.group(1))
        except Exception:
            pass
        return None

    def get_cards_data(self):
        try:
            with open(CARDS_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
        except Exception:
            data = {"line": os.environ.get("ETISALAT_NUMBER", ""), "cards": [], "wallet_balance": 0.0}

        cur_bytes = self.get_router_traffic_bytes()
        now = datetime.datetime.now()
        for c in data.get("cards", []):
            try:
                exp = datetime.datetime.strptime(c["expires_at"], "%Y-%m-%d %H:%M:%S")
                rem_sec = max(0, int((exp - now).total_seconds()))
            except Exception:
                rem_sec = 0
            c["remaining_seconds"] = rem_sec
            c["remaining_days"] = rem_sec // 86400
            c["remaining_hours"] = (rem_sec % 86400) // 3600
            c["remaining_minutes"] = (rem_sec % 3600) // 60

            # Dynamic traffic consumption tracking from router LTE hardware counters
            if cur_bytes and c.get("initial_bytes") is not None:
                # عدّاد LTE بينتصفر بعد ريستارت الراوتر — لو الحالي أقل من وقت الشحن نعايره تلقائيًا
                if cur_bytes < c["initial_bytes"]:
                    c["initial_bytes"] = cur_bytes
                    try:
                        c["counter_reset_at"] = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                        with open(CARDS_FILE, "w", encoding="utf-8") as _f:
                            json.dump(data, _f, ensure_ascii=False, indent=2)
                    except Exception:
                        pass
                diff_bytes = max(0, cur_bytes - c["initial_bytes"])
                used_mb = round(diff_bytes / (1024 * 1024), 1)
                if c.get("unit") in ("جيجابايت", "GB", "gb") or c.get("type") == "ehome_wireless":
                    used_gb = round(diff_bytes / (1024 * 1024 * 1024), 2)
                    c["used_units"] = min(c["total_units"], used_gb)
                    c["remaining_units"] = max(0.0, round(c["total_units"] - c["used_units"], 2))
                    c["used_mb"] = used_mb
                    c["remaining_mb"] = max(0.0, round((c["total_units"] * 1024) - used_mb, 1))
                elif c.get("type") == "megabytes":
                    c["used_units"] = min(c["total_units"], used_mb)
                    c["remaining_units"] = max(0.0, round(c["total_units"] - c["used_units"], 1))
                elif c.get("type") in ("social", "video"):
                    mb_per_min = 2.0 if c.get("type") == "social" else 4.0
                    est_mins = round(used_mb / mb_per_min, 1)
                    c["used_units"] = min(c["total_units"], est_mins)
                    c["remaining_units"] = max(0.0, round(c["total_units"] - c["used_units"], 1))

            tot = c.get("total_units", 1) or 1
            used = c.get("used_units", 0)
            c["percent_used"] = round((used / tot) * 100, 1)
            c["percent_remaining"] = round(100 - c["percent_used"], 1)
            c["is_active"] = (rem_sec > 0 and c.get("remaining_units", 0) > 0)
        return data

    def save_cards_data(self, data):
        os.makedirs(DATA_DIR, exist_ok=True)
        with open(CARDS_FILE, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)

    def get_router_status(self):
        s = self.get_session()
        res = {
            "connected": False,
            "ip": "--",
            "operator": "e& Etisalat",
            "signal": "99%",
            "signal_dbm": "--",
            "error": None
        }
        if not s:
            res["error"] = "تعذر الوصول للراوتر (192.168.0.1)"
            return res

        try:
            r = s.get(f"{self.host}/home.htm")
            m_ip = re.search(r"usb0,([0-9.]+),", r.text)
            if m_ip and m_ip.group(1) != "0.0.0.0":
                res["ip"] = m_ip.group(1)
                res["connected"] = True
            m_sig = re.search(r'ltesignal="([^"]+)";', r.text)
            if m_sig:
                parts = m_sig.group(1).split(",")
                if len(parts) >= 1 and parts[0] != "99":
                    res["signal"] = f"{parts[0]}%"
        except Exception as e:
            res["error"] = str(e)
        return res

    def query_wallet_balance(self):
        s = self.get_session()
        if not s:
            return {"ok": False, "error": "تعذر تسجيل الدخول بالراوتر"}

        def step(menu_val, is_start=False):
            if is_start:
                s.post(f"{self.host}/boafrm/formEtisalatUSSDSetup", data={
                    "ussdCommand": "", "ussdMenuCommand": "", "ussdStatusValue": "menu",
                    "ussdCancelClick": "1", "balanceInquiry": "0", "submitUrl": "/ussd.htm"
                })
                time.sleep(1)
                r = s.post(f"{self.host}/boafrm/formEtisalatUSSDSetup", data={
                    "ussdCommand": "*777#", "ussdMenuCommand": "", "ussdStatusValue": "ussd",
                    "ussdCancelClick": "0", "balanceInquiry": "0", "submitUrl": "/ussd.htm"
                })
            else:
                r = s.post(f"{self.host}/boafrm/formEtisalatUSSDSetup", data={
                    "ussdCommand": "", "ussdMenuCommand": menu_val, "ussdStatusValue": "menu",
                    "ussdCancelClick": "0", "balanceInquiry": "0", "submitUrl": "/ussd.htm"
                })
            m = re.search(r"<textarea[^>]*>(.*?)</textarea>", r.text, re.DOTALL)
            txt = m.group(1).strip() if m else ""
            try: txt = txt.encode("latin1").decode("utf-8")
            except: pass
            return txt

        try:
            s.get(f"{self.host}/ussd.htm")
            step("", True)
            time.sleep(1.2)
            step("0")
            time.sleep(1.2)
            step("4")
            time.sleep(1.2)
            ans = step(self.pin)
            try:
                s.post(f"{self.host}/boafrm/formEtisalatUSSDSetup", data={
                    "ussdCommand": "", "ussdMenuCommand": "", "ussdStatusValue": "menu",
                    "ussdCancelClick": "1", "balanceInquiry": "0", "submitUrl": "/ussd.htm"
                })
            except Exception:
                pass

            bal = None
            if "غير مشترك" not in ans and "خطأ" not in ans:
                m_bal = re.search(r"رصيد(?:.*?محفظت\w+)?\D{0,15}?([\d,]+(?:\.\d+)?)", ans)
                if m_bal:
                    try: bal = float(m_bal.group(1).replace(",", ""))
                    except Exception: pass
                else:
                    m_num = re.search(r"([\d,]+(?:\.\d+)?)\s*(?:جنيه|ج\.م|LE)", ans)
                    if m_num:
                        try: bal = float(m_num.group(1).replace(",", ""))
                        except Exception: pass

            if bal is not None:
                cards = self.get_cards_data()
                cards["wallet_balance"] = bal
                cards["last_sync"] = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                self.save_cards_data(cards)
                return {"ok": True, "balance": bal, "raw": ans}
            return {"ok": False, "balance": None, "raw": ans}
        except Exception as e:
            return {"ok": False, "error": str(e)}

    def transfer_etisalat_cash(self, target, amount, pin=None):
        target = str(target).strip()
        pin_to_use = str(pin or self.pin).strip()
        try:
            amt_val = int(float(amount))
        except Exception:
            amt_val = str(amount)

        s = self.get_session()
        if not s:
            return {"ok": False, "error": "تعذر تسجيل الدخول بالراوتر"}

        def step(menu_val, is_start=False):
            if is_start:
                s.post(f"{self.host}/boafrm/formEtisalatUSSDSetup", data={
                    "ussdCommand": "", "ussdMenuCommand": "", "ussdStatusValue": "menu",
                    "ussdCancelClick": "1", "balanceInquiry": "0", "submitUrl": "/ussd.htm"
                })
                time.sleep(1)
                r = s.post(f"{self.host}/boafrm/formEtisalatUSSDSetup", data={
                    "ussdCommand": "*777#", "ussdMenuCommand": "", "ussdStatusValue": "ussd",
                    "ussdCancelClick": "0", "balanceInquiry": "0", "submitUrl": "/ussd.htm"
                })
            else:
                r = s.post(f"{self.host}/boafrm/formEtisalatUSSDSetup", data={
                    "ussdCommand": "", "ussdMenuCommand": str(menu_val), "ussdStatusValue": "menu",
                    "ussdCancelClick": "0", "balanceInquiry": "0", "submitUrl": "/ussd.htm"
                })
            m = re.search(r"<textarea[^>]*>(.*?)</textarea>", r.text, re.DOTALL)
            txt = m.group(1).strip() if m else ""
            try: txt = txt.encode("latin1").decode("utf-8")
            except: pass
            return txt

        history = []
        try:
            s.get(f"{self.host}/ussd.htm")
            m0 = step("", True)
            history.append({"step": "init", "prompt": m0})
            time.sleep(1.2)

            m1 = step("1")
            history.append({"step": "menu_1", "prompt": m1})
            time.sleep(1.2)

            m2 = step(pin_to_use)
            history.append({"step": "pin", "prompt": m2})
            time.sleep(1.2)

            m3 = step(str(amt_val))
            history.append({"step": "amount", "prompt": m3})
            time.sleep(1.2)

            m4 = step(target)
            history.append({"step": "target", "prompt": m4})
            time.sleep(1.2)

            m5 = step(target)
            history.append({"step": "confirm_target", "prompt": m5})

            curr_reply = m5
            if curr_reply and ("1" in curr_reply or "تأكيد" in curr_reply) and "غير مشترك" not in curr_reply and "خطأ" not in curr_reply:
                time.sleep(1.2)
                m6 = step("1")
                history.append({"step": "final_confirm", "prompt": m6})
                curr_reply = m6

            try:
                s.post(f"{self.host}/boafrm/formEtisalatUSSDSetup", data={
                    "ussdCommand": "", "ussdMenuCommand": "", "ussdStatusValue": "menu",
                    "ussdCancelClick": "1", "balanceInquiry": "0", "submitUrl": "/ussd.htm"
                })
            except Exception:
                pass

            is_success = bool(curr_reply and ("تم تحويل" in curr_reply or "بنجاح" in curr_reply or "رقم العملية" in curr_reply or "طلبك قيد التنفيذ" in curr_reply))
            return {
                "ok": is_success,
                "reply": curr_reply,
                "history": history,
                "target": target,
                "amount": amt_val
            }
        except Exception as e:
            return {"ok": False, "error": str(e), "history": history}

    def recharge_card(self, card_type="megabytes"):
        # card_type:
        # - 'social': Option 1 (دقائق انترنت سوشيال - فيسبوك، واتساب، انستجرام، إلخ)
        # - 'video': Option 0 -> 4 (دقائق انترنت فيديو - يوتيوب، شاهد، نتفلكس، تيك توك)
        # - 'megabytes': Option 2 (انترنت ميجابايتس - لجميع المواقع 750 ميجا)
        s = self.get_session()
        if not s:
            return {"ok": False, "error": "تعذر تسجيل الدخول بالراوتر"}

        def step(menu_val, is_start=False):
            if is_start:
                s.post(f"{self.host}/boafrm/formEtisalatUSSDSetup", data={
                    "ussdCommand": "", "ussdMenuCommand": "", "ussdStatusValue": "menu",
                    "ussdCancelClick": "1", "balanceInquiry": "0", "submitUrl": "/ussd.htm"
                })
                time.sleep(1)
                r = s.post(f"{self.host}/boafrm/formEtisalatUSSDSetup", data={
                    "ussdCommand": "*777#", "ussdMenuCommand": "", "ussdStatusValue": "ussd",
                    "ussdCancelClick": "0", "balanceInquiry": "0", "submitUrl": "/ussd.htm"
                })
            else:
                r = s.post(f"{self.host}/boafrm/formEtisalatUSSDSetup", data={
                    "ussdCommand": "", "ussdMenuCommand": menu_val, "ussdStatusValue": "menu",
                    "ussdCancelClick": "0", "balanceInquiry": "0", "submitUrl": "/ussd.htm"
                })
            m = re.search(r"<textarea[^>]*>(.*?)</textarea>", r.text, re.DOTALL)
            txt = m.group(1).strip() if m else ""
            try: txt = txt.encode("latin1").decode("utf-8")
            except: pass
            return txt

        try:
            s.get(f"{self.host}/ussd.htm")
            step("", True)
            time.sleep(1.2)
            step("2") # شحن وتجديد
            time.sleep(1.2)
            step("3") # اشتراك/تجديد
            time.sleep(1.2)
            step("3") # أقوي كارت
            time.sleep(1.2)
            step("1") # اشحن لرقمك
            time.sleep(1.2)

            if card_type == "video":
                step("0") # للمزيد
                time.sleep(1.2)
                step("4") # دقائق انترنت فيديو
            elif card_type == "social":
                step("1") # دقائق انترنت سوشيال
            else: # megabytes
                step("2") # انترنت ميجابايتس

            time.sleep(1.2)
            step("1") # أقوي كارت 30
            time.sleep(1.2)
            step("1") # إشتراك
            time.sleep(1.2)
            step("1") # تأكيد
            time.sleep(1.2)
            final_res = step(self.pin)

            cur_bytes = self.get_router_traffic_bytes(s) or 0
            now_dt = datetime.datetime.now()
            now_str = now_dt.strftime("%Y-%m-%d %H:%M:%S")
            exp_str = (now_dt + datetime.timedelta(days=10)).strftime("%Y-%m-%d %H:%M:%S")
            data = self.get_cards_data()
            if "wallet_balance" in data:
                data["wallet_balance"] = max(0.0, data["wallet_balance"] - 30.0)
            data["last_sync"] = now_str

            found = False
            for c in data.get("cards", []):
                if c.get("type") == card_type:
                    c["charged_at"] = now_str
                    c["expires_at"] = exp_str
                    c["initial_bytes"] = cur_bytes
                    c["remaining_units"] = c.get("total_units", 0)
                    c["used_units"] = 0
                    found = True
                    break

            if not found:
                if card_type == "video":
                    data.setdefault("cards", []).append({
                        "id": "card_video_30",
                        "type": "video",
                        "name": "أقوى كارت 30 جنيه — دقائق فيديو",
                        "badge": "فيديو وترفيه",
                        "color": "#ef4444",
                        "total_units": 360,
                        "used_units": 0,
                        "remaining_units": 360,
                        "unit": "دقيقة فيديو",
                        "charged_at": now_str,
                        "validity_days": 10,
                        "expires_at": exp_str,
                        "initial_bytes": cur_bytes,
                        "supported": ["يوتيوب (YouTube)", "شاهد (Shahid)", "نتفلكس (Netflix)", "تيك توك (TikTok)", "Twist TV", "Viu", "Starzplay"]
                    })
                elif card_type == "social":
                    data.setdefault("cards", []).append({
                        "id": "card_social_30",
                        "type": "social",
                        "name": "أقوى كارت 30 جنيه — دقائق سوشيال",
                        "badge": "سوشيال ميديا",
                        "color": "#38bdf8",
                        "total_units": 360,
                        "used_units": 0,
                        "remaining_units": 360,
                        "unit": "دقيقة سوشيال",
                        "charged_at": now_str,
                        "validity_days": 10,
                        "expires_at": exp_str,
                        "initial_bytes": cur_bytes,
                        "supported": ["فيسبوك (Facebook)", "واتساب (WhatsApp)", "انستجرام (Instagram)", "ماسنجر (Messenger)", "إكس (Twitter)", "سناب شات (Snapchat)"]
                    })
                elif card_type == "megabytes":
                    data.setdefault("cards", []).append({
                        "id": "card_mega_30",
                        "type": "megabytes",
                        "name": "أقوى كارت 30 جنيه — انترنت ميجابايتس",
                        "badge": "جميع المواقع",
                        "color": "#34d399",
                        "total_units": 750,
                        "used_units": 0,
                        "remaining_units": 750,
                        "unit": "ميجابايت",
                        "charged_at": now_str,
                        "validity_days": 10,
                        "expires_at": exp_str,
                        "initial_bytes": cur_bytes,
                        "supported": ["جميع المواقع والتطبيقات", "تصفح عام", "تحميل", "ألعاب"]
                    })

            self.save_cards_data(data)
            return {"ok": True, "reply": final_res, "type": card_type}
        except Exception as e:
            return {"ok": False, "error": str(e)}
