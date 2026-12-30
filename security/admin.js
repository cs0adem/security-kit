import express from 'express';
import { rm } from 'node:fs/promises';
import path from 'node:path';
import { requireAuth } from './auth.js';
import { hasFlag, endSessions } from './db.js';
import { log } from './log.js';

export function admin(db) {
  const router = express.Router();
  const DIR = path.resolve(process.env.UPLOAD_DIR || 'storage/files');
  const exists = (id) => db.prepare('SELECT 1 FROM files WHERE id = ?').get(id);
  const flag = (name) => db.prepare('INSERT OR IGNORE INTO flags VALUES (?)').run(name);

  // المدير فقط، ويجب أن يكون التحقق بخطوتين مفعلاً
  router.use(requireAuth, (req, res, next) => {
    const user = db.prepare('SELECT totp_on FROM users WHERE name = ?').get(req.session.user);
    if (user?.totp_on && hasFlag(db, `admin:${req.session.user}`)) return next();
    log('admin_denied', req);
    res.sendStatus(403);
  });

  router.get('/files', (req, res) =>
    res.json(db.prepare("SELECT id, owner, size, EXISTS (SELECT 1 FROM flags WHERE name = 'ok:' || id) AS approved FROM files").all()));

  router.get('/files/:id', (req, res) => {
    if (!exists(req.params.id)) return res.sendStatus(404);
    res.download(req.params.id, 'review.txt', { root: DIR });
  });

  router.post('/files/:id/approve', (req, res) => {
    if (!exists(req.params.id)) return res.sendStatus(404);
    flag(`ok:${req.params.id}`);
    log('file_approved', req);
    res.sendStatus(204);
  });

  router.delete('/files/:id', async (req, res) => {
    if (!exists(req.params.id)) return res.sendStatus(404);
    db.prepare('DELETE FROM files WHERE id = ?').run(req.params.id);
    await rm(path.join(DIR, req.params.id), { force: true });
    log('file_removed', req);
    res.sendStatus(204);
  });

  router.post('/users/:name/ban', (req, res) => {
    const name = req.params.name.toLowerCase();
    if (name === req.session.user) return res.sendStatus(400);
    flag(`ban:${name}`);
    endSessions(db, name);
    log('user_banned', req);
    res.sendStatus(204);
  });

  router.delete('/users/:name/ban', (req, res) => {
    db.prepare('DELETE FROM flags WHERE name = ?').run(`ban:${req.params.name.toLowerCase()}`);
    res.sendStatus(204);
  });

  return router;
}
