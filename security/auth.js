import session from 'express-session';
import { randomBytes, scrypt, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';
import { log } from './log.js';

const scryptAsync = promisify(scrypt);
const SCRYPT = { N: 2 ** 15, r: 8, p: 3, maxmem: 64 * 1024 * 1024 };

export async function hashPassword(password) {
  const salt = randomBytes(16);
  const key = await scryptAsync(password, salt, 64, SCRYPT);
  return `${salt.toString('hex')}:${key.toString('hex')}`;
}

export async function verifyPassword(password, stored) {
  const [salt, key] = stored.split(':').map((h) => Buffer.from(h, 'hex'));
  return timingSafeEqual(await scryptAsync(password, salt, 64, SCRYPT), key);
}

export function sessions(store) {
  const prod = process.env.NODE_ENV === 'production';
  const secret = process.env.SESSION_SECRET ?? '';
  if (secret.length < 32) throw new Error('ضع SESSION_SECRET (32 حرفاً على الأقل) في ملف .env');
  return session({
    store,
    name: prod ? '__Host-sid' : 'sid',
    secret,
    resave: false,
    saveUninitialized: false,
    cookie: { httpOnly: true, secure: prod, sameSite: 'lax', maxAge: 2 * 60 * 60 * 1000 },
  });
}

export function csrfToken(req) {
  req.session.csrf ??= randomBytes(32).toString('hex');
  return req.session.csrf;
}

export function csrfProtect(req, res, next) {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
  const sent = Buffer.from(String(req.get('x-csrf-token') ?? req.body?._csrf ?? ''));
  const real = Buffer.from(req.session.csrf ?? '');
  if (real.length && sent.length === real.length && timingSafeEqual(sent, real)) return next();
  log('csrf_blocked', req);
  res.status(403).json({ error: 'رمز CSRF غير صالح' });
}

// جلسة جديدة بعد الدخول (ضد Session Fixation)
export const startSession = (req, username) =>
  new Promise((resolve, reject) => {
    req.session.regenerate((err) => {
      if (err) return reject(err);
      req.session.user = username;
      resolve(csrfToken(req));
    });
  });

export function requireAuth(req, res, next) {
  if (req.session.user) return next();
  res.status(401).json({ error: 'سجّل الدخول أولاً' });
}
