// التحقق بخطوتين (متوافق مع Google Authenticator)
import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

const ABC = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
export const newSecret = () => Array.from(randomBytes(32), (b) => ABC[b % 32]).join('');

function decode(secret) {
  const bits = [...secret].map((c) => ABC.indexOf(c).toString(2).padStart(5, '0')).join('');
  return Buffer.from(bits.match(/.{8}/g).map((byte) => parseInt(byte, 2)));
}

export function totp(secret, step) {
  const message = Buffer.alloc(8);
  message.writeBigUInt64BE(BigInt(step));
  const hash = createHmac('sha1', decode(secret)).update(message).digest();
  const number = hash.readUInt32BE(hash[19] & 15) & 0x7fffffff;
  return String(number % 1_000_000).padStart(6, '0');
}

// يرجع رقم الفترة إذا كان الرمز صحيحاً ولم يُستعمل من قبل
export function verifyTotp(secret, code, lastStep = 0) {
  const now = Math.floor(Date.now() / 30_000);
  return [now - 1, now, now + 1].find(
    (step) => step > lastStep && timingSafeEqual(Buffer.from(totp(secret, step)), Buffer.from(code)),
  );
}
