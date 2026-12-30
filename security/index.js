import express from 'express';
import { headers, corsGuard } from './headers.js';
import { globalLimiter } from './limits.js';
import { sessions, csrfProtect, csrfToken } from './auth.js';
import { SqliteStore } from './db.js';

// سطر واحد يركّب كل الحمايات العامة على موقعك
export function protect(app, { db }) {
  app.disable('x-powered-by');
  if (process.env.TRUST_PROXY) app.set('trust proxy', Number(process.env.TRUST_PROXY));
  app.use(headers, corsGuard, globalLimiter());
  app.use(express.json({ limit: '10kb' }), express.urlencoded({ limit: '10kb' }));
  app.use(sessions(new SqliteStore(db)), csrfProtect);
  app.get('/api/csrf', (req, res) => res.json({ csrfToken: csrfToken(req) }));
}

export function errorHandler(err, req, res, next) {
  const status = err.code === 'LIMIT_FILE_SIZE' ? 413 : (err.status ?? 500);
  if (status >= 500) console.error(err);
  res.status(status).json({ error: status < 500 ? 'طلب غير صالح' : 'خطأ في الخادم' });
}

export { openDb } from './db.js';
export { accounts } from './accounts.js';
export { recovery } from './recovery.js';
export { admin } from './admin.js';
export { scripts } from './upload.js';
export { requireAuth } from './auth.js';
export { validate, escapeHtml } from './validate.js';
export { safeRedirect, safeFetch } from './safe.js';
