# مشغل بايثون (PyHoster)

| الجزء | المكان | الملفات |
|---|---|---|
| الواجهة | Cloudflare Pages | `static/` و `functions/` |
| الخادم الذي يشغّل الأكواد 24/7 | Railway | `app.py` `runner.py` `db.py` `Dockerfile` |

Cloudflare Pages لا يشغّل عمليات بايثون دائمة، لذلك يجب أن يبقى الخادم على Railway.

## النشر على Cloudflare Pages

1. من لوحة Cloudflare: **Workers & Pages** ← **Create** ← **Pages** ← **Connect to Git**.
2. اختر هذا المستودع، وسمِّ المشروع `pyhoster`.
3. Framework preset: **None**، واترك Build command فارغاً، و Build output directory: `static`.
4. اضغط **Save and Deploy**.

ارفع المشروع بربط Git كما سبق، وليس بسحب الملفات، حتى تعمل `functions/`.
إذا تغيّر رابط الخادم على Railway فعدّل `BACKEND_URL` في `wrangler.toml`.
