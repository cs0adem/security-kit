import { openDb } from '../security/db.js';

const name = process.argv[2]?.toLowerCase();
const db = openDb();
if (!name || !db.prepare('SELECT 1 FROM users WHERE name = ?').get(name)) {
  console.error('الاستعمال: node --env-file=.env tools/make-admin.js اسم_حساب_موجود');
  process.exit(1);
}
db.prepare('INSERT OR IGNORE INTO flags VALUES (?)').run(`admin:${name}`);
console.log(`${name} صار مديراً (يجب تفعيل التحقق بخطوتين)`);
