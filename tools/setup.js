// ينشئ ملف .env بمفاتيح عشوائية (مرة واحدة)
import { writeFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';

const secret = () => randomBytes(32).toString('hex');
const env = `NODE_ENV=development
PORT=3000
SESSION_SECRET=${secret()}
DATA_KEY=${secret()}
ALLOWED_ORIGINS=
TRUST_PROXY=
`;

try {
  writeFileSync('.env', env, { flag: 'wx', mode: 0o600 });
  console.log('تم إنشاء ملف .env');
} catch (error) {
  if (error.code !== 'EEXIST') throw error;
  console.log('ملف .env موجود من قبل ولم يتغير');
}
