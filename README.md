# Security Kit v3: حماية جاهزة لموقعك

> تنبيه: هذا المشروع قاعدة للبداية، ولم يراجعه مختص أمني.
> عند النشر ضع `NODE_ENV=production`، وإذا كان موقعك خلف Proxy ضع `TRUST_PROXY=1`.

## تجربة سريعة (Node.js 22.13 أو أحدث)
```bash
npm install
npm run setup
npm test
npm start
```

## اختر حسب نوع موقعك

### 1) موقع Node.js + Express (يحتاج Node 22.13 أو أحدث)
انسخ مجلد `security` إلى مشروعك، وتأكد أن `package.json` فيه `"type": "module"`، ثم:

```bash
npm install express@5 express-session express-rate-limit helmet cors zod multer
```

```js
import express from 'express';
import { protect, errorHandler, openDb, accounts, scripts, recovery, admin } from './security/index.js';

const db = openDb();
const app = express();
protect(app, { db });                 // الحمايات العامة
app.use('/api', accounts(db));        // الحسابات (اختياري)
app.use('/api/scripts', scripts(db)); // رفع السكريبتات (اختياري)
app.use('/api', recovery(db, sendMail)); // sendMail(to, subject, token): خدمة بريدك
app.use('/api/admin', admin(db));
// مساراتك هنا
app.use(errorHandler);
app.listen(3000);
```
انسخ `.env.example` إلى `.env`، ضع `SESSION_SECRET` و `DATA_KEY`، وشغّل بـ `node --env-file=.env server.js`. أضف `.env` و `storage/` إلى `.gitignore`.

### 2) موقع HTML أو PHP على استضافة Apache
ضع `configs/.htaccess` في مجلد الموقع (يحتاج HTTPS مفعلاً).

### 3) موقع ثابت على سيرفر Nginx
عدّل `configs/nginx.conf` (النطاق والمسارات). ملفات PHP محظورة فيه عمداً.

الخياران 2 و 3 يعطيان حماية على مستوى السيرفر فقط، ولا يحميان كود PHP نفسه.

## ماذا تحمي نسخة Node.js
- XSS (سياسة CSP ودالة `escapeHtml`)، و Clickjacking، و CORS
- CSRF وسرقة الجلسة، وتشفير كلمات المرور
- تخمين كلمات المرور وكثرة الطلبات والبوتات البسيطة
- SQL Injection في استعلامات الحزمة (استعمل `?` في استعلاماتك أيضاً)
- التحقق بخطوتين
- رفع الملفات: النوع والحجم والعدد، والحذف لصاحب الملف
- Open Redirect (`safeRedirect`) و SSRF (`safeFetch`)

## API
- `GET /api/csrf` ثم أرسل الرمز في `x-csrf-token` (أو حقل `_csrf`)، واستعمل الرمز الجديد بعد الدخول
- `POST /api/register` و `/api/login` (`username`, `password`, `code`) و `/api/logout`
- `POST /api/2fa/setup` (`password`) ثم `/api/2fa/enable` (`code`)
- `POST /api/scripts` (حقل `script`)، و `GET` أو `DELETE /api/scripts/:id`

سياسة CSP تمنع السكريبت داخل HTML ومن مواقع خارجية (CDN). عدّلها في `security/headers.js`.

## الجديد في v3
- `POST /api/password` (`password`, `newPassword`)
- `POST /api/email` ثم `/api/email/verify` (`token`)، و `/api/forgot` (`username`) ثم `/api/reset` (`token`, `password`)
- 8 رموز احتياطية عند تفعيل التحقق بخطوتين
- السكريبت لا يظهر للآخرين حتى يوافق عليه المدير
- المدير: `GET /api/admin/files`، `GET` أو `DELETE /api/admin/files/:id`، `POST .../approve`، و `POST` أو `DELETE /api/admin/users/:name/ban`
- تعيين مدير: `node --env-file=.env tools/make-admin.js username`
- نسخ احتياطي: `node --env-file=.env tools/backup.js`

## ما لا تغطيه
- لا توجد صفحات واجهة (HTML)، ولا خدمة بريد جاهزة
- لا يوجد فحص آلي للسكريبتات الخبيثة: المدير يراجعها بنفسه
- قاعدة البيانات نفسها غير مشفرة (المشفر هو أسرار التحقق بخطوتين)
- DDoS يحتاج خدمة مثل Cloudflare
- لا توجد حماية 100%
