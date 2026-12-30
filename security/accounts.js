import express from 'express';
import { randomBytes } from 'node:crypto';
import { z } from 'zod';
import { hashPassword, verifyPassword, startSession, requireAuth } from './auth.js';
import { loginLimiter, accountLimiter, registerLimiter, twoFactorLimiter, honeypot } from './limits.js';
import { credentials, loginForm, code, validate } from './validate.js';
import { newSecret, verifyTotp } from './totp.js';
import { log } from './log.js';
import { seal, unseal, sha256, randomToken } from './crypto.js';
import { hasFlag } from './db.js';

export function accounts(db) {
  const router = express.Router();
  seal('check'); // يتوقف التشغيل إذا كان DATA_KEY ناقصاً
  const find = db.prepare('SELECT * FROM users WHERE name = ?');
  const dummy = hashPassword(randomBytes(16).toString('hex'));
  const check = async (user, password) =>
    (await verifyPassword(password, user?.hash ?? (await dummy))) && Boolean(user);
  const useCode = (user, value) => {
    if (value?.length === 16) {
      // رمز احتياطي: يُستعمل مرة واحدة
      return db.prepare("DELETE FROM tokens WHERE hash = ? AND kind = 'backup'").run(sha256(`${user.name}:${value}`)).changes === 1;
    }
    const step = value && verifyTotp(unseal(user.totp), value, user.last_step);
    if (!step) return false;
    return db.prepare('UPDATE users SET last_step = ? WHERE name = ? AND last_step < ?').run(step, user.name, step).changes === 1;
  };

  router.post('/register', registerLimiter(), honeypot, validate(credentials), async (req, res) => {
    const hash = await hashPassword(req.body.password);
    const done = db.prepare('INSERT OR IGNORE INTO users (name, hash) VALUES (?, ?)').run(req.body.username, hash);
    if (!done.changes) return res.status(409).json({ error: 'تعذر إنشاء الحساب' });
    res.status(201).json({ ok: true });
  });

  router.post('/login', loginLimiter(), honeypot, validate(loginForm), accountLimiter(), async (req, res) => {
    const user = find.get(req.body.username);
    if (!(await check(user, req.body.password))) {
      log('login_failed', req);
      return res.status(401).json({ error: 'بيانات الدخول خاطئة' });
    }
    if (hasFlag(db, `ban:${user.name}`)) return res.status(403).json({ error: 'الحساب محظور' });
    if (user.totp_on && !useCode(user, req.body.code)) {
      return res.status(401).json({ error: 'رمز التحقق مطلوب أو خاطئ', twoFactor: true });
    }
    res.json({ csrfToken: await startSession(req, user.name) });
  });

  router.post('/logout', requireAuth, (req, res) => req.session.destroy(() => res.sendStatus(204)));

  const passwordOnly = z.object({ password: z.string().max(128) });
  router.post('/2fa/setup', requireAuth, twoFactorLimiter(), validate(passwordOnly), async (req, res) => {
    const user = find.get(req.session.user);
    if (user.totp_on || !(await check(user, req.body.password))) return res.status(403).json({ error: 'غير مسموح' });
    const secret = newSecret();
    db.prepare('UPDATE users SET totp = ? WHERE name = ?').run(seal(secret), user.name);
    res.json({ secret, url: `otpauth://totp/MySite:${user.name}?secret=${secret}&issuer=MySite` });
  });

  router.post('/2fa/enable', requireAuth, twoFactorLimiter(), validate(z.object({ code })), (req, res) => {
    const user = find.get(req.session.user);
    if (!user.totp || !useCode(user, req.body.code)) return res.status(400).json({ error: 'رمز خاطئ' });
    db.prepare('UPDATE users SET totp_on = 1 WHERE name = ?').run(user.name);
    db.prepare("DELETE FROM tokens WHERE user = ? AND kind = 'backup'").run(user.name);
    const backupCodes = Array.from({ length: 8 }, () => randomToken(8));
    const save = db.prepare("INSERT INTO tokens VALUES (?, ?, 'backup', NULL, ?)");
    for (const value of backupCodes) save.run(sha256(`${user.name}:${value}`), user.name, Number.MAX_SAFE_INTEGER);
    res.json({ ok: true, backupCodes }); // تظهر مرة واحدة فقط
  });

  return router;
}
