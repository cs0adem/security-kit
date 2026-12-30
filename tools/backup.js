// نسخة احتياطية لقاعدة البيانات (الملفات المرفوعة انسخها على حدة)
import { mkdirSync } from 'node:fs';
import { openDb } from '../security/db.js';

mkdirSync('backups', { recursive: true });
const file = `backups/app-${new Date().toISOString().replace(/[:.]/g, '-')}.db`;
openDb().prepare('VACUUM INTO ?').run(file);
console.log(file);
