import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';

export const sha256 = (text) => createHash('sha256').update(text).digest('hex');
export const randomToken = (bytes = 32) => randomBytes(bytes).toString('hex');

function key() {
  const hex = process.env.DATA_KEY ?? '';
  if (!/^[0-9a-f]{64}$/i.test(hex)) throw new Error('ضع DATA_KEY (64 حرفاً hex) في ملف .env');
  return Buffer.from(hex, 'hex');
}

// تشفير AES-256-GCM للأسرار المخزنة
export function seal(text) {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key(), iv);
  const data = Buffer.concat([cipher.update(text, 'utf8'), cipher.final()]);
  return [iv, cipher.getAuthTag(), data].map((b) => b.toString('hex')).join(':');
}

export function unseal(value) {
  if (!value.includes(':')) return value; // بيانات النسخة 2
  const [iv, tag, data] = value.split(':').map((h) => Buffer.from(h, 'hex'));
  const decipher = createDecipheriv('aes-256-gcm', key(), iv, { authTagLength: 16 });
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(data), decipher.final()]).toString('utf8');
}
