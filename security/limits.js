import { rateLimit } from 'express-rate-limit';
import { log } from './log.js';

const make = (limit, extra = {}) =>
  rateLimit({
    windowMs: 15 * 60 * 1000,
    limit,
    standardHeaders: 'draft-8',
    legacyHeaders: false,
    handler: (req, res) => {
      log('rate_limited', req);
      res.status(429).json({ error: 'طلبات كثيرة، حاول لاحقاً' });
    },
    ...extra,
  });

export const globalLimiter = () => make(300);
export const twoFactorLimiter = () => make(10);
export const uploadLimiter = () => make(30);
export const registerLimiter = () => make(5);
// ضد التخمين (Brute Force): حسب IP ثم حسب اسم الحساب
export const loginLimiter = () => make(20, { skipSuccessfulRequests: true });
export const accountLimiter = () =>
  make(8, { skipSuccessfulRequests: true, keyGenerator: (req) => req.body.username });

// ضد البوتات: حقل مخفي اسمه website لا يملؤه الإنسان
export function honeypot(req, res, next) {
  if (req.body?.website) {
    log('bot_blocked', req);
    return res.status(400).json({ error: 'طلب مرفوض' });
  }
  next();
}
