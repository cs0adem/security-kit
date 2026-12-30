import express from 'express';
import multer from 'multer';
import { randomUUID } from 'node:crypto';
import { mkdir, writeFile, rm } from 'node:fs/promises';
import path from 'node:path';
import { requireAuth } from './auth.js';
import { uploadLimiter } from './limits.js';
import { hasFlag } from './db.js';

// التخزين خارج أي مجلد عام، ولا يتم تنفيذ أي ملف
const MAX_FILES = 20; // لكل حساب
const MAX_TOTAL = 200 * 1024 * 1024; // للموقع كله
const ALLOWED = new Set(['.lua', '.js', '.py', '.txt']);

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 512 * 1024, files: 1, fields: 5 },
  fileFilter: (req, file, cb) => cb(null, ALLOWED.has(path.extname(file.originalname).toLowerCase())),
});

function isText(buffer) {
  if (buffer.includes(0)) return false;
  try {
    new TextDecoder('utf-8', { fatal: true }).decode(buffer);
    return true;
  } catch {
    return false;
  }
}

export function scripts(db) {
  const DIR = path.resolve(process.env.UPLOAD_DIR || 'storage/files');
  const router = express.Router();

  router.post('/', requireAuth, uploadLimiter(), upload.single('script'), async (req, res) => {
    if (!req.file || !isText(req.file.buffer)) return res.status(400).json({ error: 'ملف غير مسموح' });
    const owner = req.session.user;
    // لا يوجد await بين فحص الحد وحجز المكان
    const { n } = db.prepare('SELECT COUNT(*) AS n FROM files WHERE owner = ?').get(owner);
    const { total } = db.prepare('SELECT COALESCE(SUM(size), 0) AS total FROM files').get();
    if (n >= MAX_FILES || total + req.file.size > MAX_TOTAL) return res.status(403).json({ error: 'تجاوزت الحد المسموح' });
    const id = randomUUID(); // لا نستعمل اسم الملف الأصلي (ضد Path Traversal)
    db.prepare('INSERT INTO files VALUES (?, ?, ?)').run(id, owner, req.file.size);
    try {
      await mkdir(DIR, { recursive: true });
      await writeFile(path.join(DIR, id), req.file.buffer, { flag: 'wx', mode: 0o600 });
    } catch (error) {
      db.prepare('DELETE FROM files WHERE id = ?').run(id);
      throw error;
    }
    res.status(201).json({ id });
  });

  // تنزيل فقط (attachment) حتى لا يعمل المحتوى داخل المتصفح
  router.get('/:id', (req, res) => {
    if (!/^[0-9a-f-]{36}$/.test(req.params.id)) return res.sendStatus(404);
    // لا يراه الآخرون قبل موافقة المدير
    const row = db.prepare('SELECT owner FROM files WHERE id = ?').get(req.params.id);
    if (!row || (row.owner !== req.session.user && !hasFlag(db, `ok:${req.params.id}`))) return res.sendStatus(404);
    res.download(req.params.id, 'script.txt', { root: DIR }, (err) => {
      if (err && !res.headersSent) res.sendStatus(404);
    });
  });

  // الحذف لصاحب الملف فقط
  router.delete('/:id', requireAuth, async (req, res) => {
    const done = db.prepare('DELETE FROM files WHERE id = ? AND owner = ?').run(req.params.id, req.session.user);
    if (!done.changes) return res.sendStatus(404);
    await rm(path.join(DIR, req.params.id), { force: true });
    res.sendStatus(204);
  });

  return router;
}
