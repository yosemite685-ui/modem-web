# لوحة الفلاشة — Modem Web Panel

لوحة ويب محلية (Flask) للتحكم في فلاشات/مودمات Vodafone K3770 و e& E1550 ومتابعة رسايل SMS، أكواد USSD، محافظ الكاش (فودافون كاش / اتصالات كاش)، واستهلاك باقات راوتر D-Link DWR-M920.

> **Status:** مستخرج من `/opt/modem-web` على اللاب القديم (`abduirhman-Latitude-5480`) بعد تنقية الأسرار والبيانات الشخصية من الكود.

## المزايا

- **كشف المودمات عبر AT مباشرة** بدون ModemManager — تجميع بورتات `ttyUSB*` حسب IMEI.
- **رسايل SMS** — مزامنة كل 12 ثانية وتخزين محلي في SQLite (`data/sms.db` مع WAL) وتفريغ الشريحة تلقائيًا.
- **USSD** — بدء/رد/إلغاء جلسات USSD متشعبة (`*9#` فودافون كاش، `*9*13#` رصيد، `*777#` اتصالات كاش).
- **محافظ الكاش** — استعلام رصيد وتحويل (فودافون عبر USSD على K3770، واتصالات عبر واجهة راوتر D-Link DWR-M920).
- **المكالمات الصوتية** (E1550 فقط) — رن/قبول/إنهاء + بث صوت PCM عبر WebAudio و HTTPS.
- **متابعة استهلاك الباقات** — كروت الفكة على الراوتر مع مؤقتات تنازلية.
- **تحديثات لحظية** — SSE عبر `/api/stream`.

## المتطلبات

- Python 3.9+
- Linux مع بورتات `/dev/ttyUSB*` وصلاحيات مجموعة `dialout`
- حزم النظام: `python-gammu` (أو تثبيت `gammu` من المستودع)
- راوتر D-Link DWR-M920 (لمزايا اتصالات كاش واستهلاك الباقات فقط)

```bash
pip install -r requirements.txt
```

## الإعداد

1. انسخ ملف القيم النموذجية وعدّل القيم:

```bash
cp .env.example .env
```

2. أنشئ ملف كلمة مرور لوحة الويب بصلاحيات مقيدة:

```bash
printf '%s' 'ضع-كلمة-مرور-قوية-هنا' > .authpass
chmod 600 .authpass
```

3. المتغيرات الأساسية في `.env`:

| المتغير | الوصف |
|---|---|
| `MW_DIR` | مسار التطبيق (الافتراضي مجلد المشروع) |
| `VODAFONE_IMEI` / `ETISALAT_IMEI_K3565` / `ETISALAT_IMEI_E1550` | IMEI المودمات لتجميع البورتات وتحديد الموديل |
| `VODAFONE_NUMBER` / `ETISALAT_NUMBER` | أرقام الشرائح المعروضة في الواجهة |
| `VODAFONE_CASH_PIN` / `ETISALAT_CASH_PIN` | أرقام محافظ الكاش (PIN) |
| `ROUTER_HOST` / `ROUTER_USER` / `ROUTER_PASS` | بيانات راوتر D-Link DWR-M920 |
| `TEST_CALL_NUMBER` | رقم تجربة للمكالمة الواردة |

> **ملاحظة:** ملف `.authpass` هو مصدر كلمة المرور الفعلي في `app.py`، والنشر عبر `modem-web.service.example` يمرر `.env` تلقائيًا.

## التشغيل

```bash
python3 app.py
```

- HTTP: `http://0.0.0.0:8390`
- HTTPS (إن وُجد `cert.pem` و `key.pem` في مجلد التطبيق): `https://0.0.0.0:8391`

كخدمة systemd:

```bash
sudo cp modem-web.service.example /etc/systemd/system/modem-web.service
sudo systemctl daemon-reload
sudo systemctl enable --now modem-web
```

## هيكل الملفات

| الملف | الوصف |
|---|---|
| `app.py` | تطبيق Flask والمسارات (33 endpoint) |
| `call_store.py` | قاعدة SMS SQLite + قناة AT + فك ترميز USSD |
| `router_client.py` | عميل واجهة راوتر D-Link DWR-M920 (كروت/محفظة/USSD) |
| `voiceprobe.py` | فحص دعم الصوت `AT^CVOICE` |
| `static/app.js` | واجهة العميل (SSE، USSD، SMS، مكالمات) |
| `static/style.css` | التنسيقات |
| `templates/index.html` | قالب الصفحة (RTL عربي) |

## ملاحظات أمنية

- لا تُرفع `.env` أو `.authpass` أو `data/` أو `cfg/` أو `*.db` أو `cert.pem`/`key.pem` إلى Git (مضافة إلى `.gitignore`).
- ملفات `data/state.json` و `data/cards.json` تحتوي بيانات تشغيل حقيقية — تُنشأ تلقائيًا عند التشغيل.

## الترخيص

MIT
