import express from 'express';
import { z } from 'zod';
import { hashPassword, verifyPassword, requireAuth } from './auth.js';
import { registerLimiter, twoFactorLimiter } from './limits.js';
import { validate } from './validate.js';
import { sha256, randomToken } from './crypto.js';
import { endSessions } from './db.js';

// أثناء التطوير فقط يُطبع الرمز في الطرفية
const devMail = (to, subject, token) => console.log({ to, subject, token });

export function recovery(db, sendMail = process.env.NODE_ENV === 'production' ? null : devMail) {
  const router = express.Router();
  const find = db.prepare('SELECT * FROM users WHERE name = ?');
  const newPassword = z.string().min(10).max(128);
  const password = z.string().max(128);
  const token = z.string().regex(/^[0-9a-f]{64}$/);

  const setPassword = async (name, value) => {
    db.prepare('UPDATE users SET hash = ? WHERE name = ?').run(await hashPassword(value), name);
    db.prepare("DELETE FROM tokens WHERE user = ? AND kind IN ('reset', 'email')").run(name);
    endSessions(db, name); // خروج من كل الأجهزة
  };

  router.post('/password', requireAuth, twoFactorLimiter(), validate(z.object({ password, newPassword })), async (req, res) => {
    const user = find.get(req.session.user);
    if (!(await verifyPassword(req.body.password, user.hash))) return res.sendStatus(403);
    await setPassword(user.name, req.body.newPassword);
    req.session.destroy(() => res.json({ ok: true }));
  });

  if (!sendMail) return router; // بدون خدمة بريد لا يوجد استرجاع

  const issue = (name, kind, data) => {
    const value = randomToken();
    db.prepare('DELETE FROM tokens WHERE user = ? AND kind = ?').run(name, kind);
    db.prepare('INSERT INTO tokens VALUES (?, ?, ?, ?, ?)').run(sha256(value), name, kind, data, Date.now() + 30 * 60_000);
    return value;
  };
  // رمز يُستعمل مرة واحدة وينتهي بعد 30 دقيقة
  const consume = (value, kind) =>
    db.prepare('DELETE FROM tokens WHERE hash = ? AND kind = ? AND expires > ? RETURNING user, data').get(sha256(value), kind, Date.now());
  const mail = (...args) => void Promise.resolve().then(() => sendMail(...args)).catch(console.error);

  router.post('/email', requireAuth, registerLimiter(), validate(z.object({ email: z.email().max(200), password })), async (req, res) => {
    const user = find.get(req.session.user);
    if (!(await verifyPassword(req.body.password, user.hash))) return res.sendStatus(403);
    mail(req.body.email, 'تأكيد البريد', issue(user.name, 'email', req.body.email));
    res.json({ ok: true });
  });

  router.post('/email/verify', twoFactorLimiter(), validate(z.object({ token })), (req, res) => {
    const row = consume(req.body.token, 'email');
    if (!row) return res.sendStatus(400);
    db.prepare('INSERT OR REPLACE INTO emails VALUES (?, ?)').run(row.user, row.data);
    res.json({ ok: true });
  });

  router.post('/forgot', registerLimiter(), validate(z.object({ username: z.string().max(30) })), (req, res) => {
    const name = req.body.username.toLowerCase();
    const row = db.prepare('SELECT email FROM emails WHERE user = ?').get(name);
    if (row) mail(row.email, 'استرجاع كلمة السر', issue(name, 'reset', null));
    res.json({ ok: true }); // نفس الرد دائماً حتى لا نكشف الحسابات
  });

  router.post('/reset', twoFactorLimiter(), validate(z.object({ token, password: newPassword })), async (req, res) => {
    const row = consume(req.body.token, 'reset');
    if (!row) return res.sendStatus(400);
    await setPassword(row.user, req.body.password);
    res.json({ ok: true });
  });

  return router;
}
