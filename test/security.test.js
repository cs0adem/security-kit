import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';

process.env.SESSION_SECRET = 'test-only-secret-'.repeat(3);
process.env.DATA_KEY = 'a'.repeat(64);
process.env.UPLOAD_DIR = await mkdtemp(path.join(tmpdir(), 'kit-'));
const { createApp } = await import('../server.js');
const { openDb, safeRedirect, safeFetch } = await import('../security/index.js');
const { totp } = await import('../security/totp.js');

const db = openDb(':memory:');
const mails = [];
const server = createApp(db, (to, subject, token) => mails.push(token)).listen(0);
await new Promise((r) => server.once('listening', r));
const base = `http://127.0.0.1:${server.address().port}`;
after(async () => {
  server.close();
  await rm(process.env.UPLOAD_DIR, { recursive: true, force: true });
});

function client() {
  let cookie = '';
  let token = '';
  const call = async (url, { json, form, method, csrf = true } = {}) => {
    const headers = { cookie };
    if (csrf) headers['x-csrf-token'] = token;
    if (json) headers['content-type'] = 'application/json';
    const res = await fetch(base + url, {
      method: method ?? (json || form ? 'POST' : 'GET'),
      headers,
      body: json ? JSON.stringify(json) : form,
    });
    const set = res.headers.get('set-cookie');
    if (set) cookie = set.split(';')[0];
    if (res.headers.get('content-type')?.includes('json')) {
      res.data = await res.json();
      token = res.data.csrfToken ?? token;
    }
    return res;
  };
  return call;
}
const password = 'a-long-password-123';
const file = (name, data) => {
  const form = new FormData();
  form.append('script', new Blob([data]), name);
  return form;
};
const alice = client();
const bob = client();

test('headers, CSRF, bots, SQL injection', async () => {
  const res = await alice('/api/csrf');
  assert.match(res.headers.get('content-security-policy'), /frame-ancestors 'none'/);
  assert.equal(res.headers.get('x-powered-by'), null);
  const json = { username: 'alice', password };
  assert.equal((await alice('/api/login', { json, csrf: false })).status, 403);
  assert.equal((await alice('/api/register', { json: { ...json, website: 'spam' } })).status, 400);
  assert.equal((await alice('/api/register', { json: { username: "' OR 1=1 --", password } })).status, 400);
});

test('upload and owner-only delete', async () => {
  for (const [call, username] of [[alice, 'alice'], [bob, 'bob']]) {
    await call('/api/csrf');
    assert.equal((await call('/api/register', { json: { username, password } })).status, 201);
    assert.equal((await call('/api/login', { json: { username, password } })).status, 200);
  }
  assert.equal((await alice('/api/scripts', { form: file('x.exe', 'MZ') })).status, 400);
  assert.equal((await alice('/api/scripts', { form: file('x.lua', 'a'.repeat(600_000)) })).status, 413);
  const url = `/api/scripts/${(await alice('/api/scripts', { form: file('x.lua', 'print(1)') })).data.id}`;
  assert.equal((await bob(url, { method: 'DELETE' })).status, 404);
  assert.equal((await alice(url, { method: 'DELETE' })).status, 204);
  assert.equal((await alice(url)).status, 404);
  for (let i = 0; i < 20; i++) assert.equal((await alice('/api/scripts', { form: file('x.lua', 'a') })).status, 201);
  assert.equal((await alice('/api/scripts', { form: file('x.lua', 'a') })).status, 403);
});

test('two-factor login', async () => {
  assert.equal(totp('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', 1), '287082'); // RFC 6238
  const { secret } = (await alice('/api/2fa/setup', { json: { password } })).data;
  const step = Math.floor(Date.now() / 30_000);
  assert.equal((await alice('/api/2fa/enable', { json: { code: totp(secret, step) } })).status, 200);
  await alice('/api/logout', { method: 'POST' });
  await alice('/api/csrf');
  const json = { username: 'alice', password };
  assert.equal((await alice('/api/login', { json })).status, 401);
  assert.equal((await alice('/api/login', { json: { ...json, code: totp(secret, step) } })).status, 401); // مستعمل
  assert.equal((await alice('/api/login', { json: { ...json, code: totp(secret, step + 1) } })).status, 200);
});

test('redirect, SSRF, brute force', async () => {
  assert.equal(safeRedirect('//evil.com'), '/');
  assert.equal(safeRedirect('/home'), '/home');
  await assert.rejects(safeFetch('https://127.0.0.1/', ['example.com']));
  let status;
  for (let i = 0; i < 9; i++) status = (await bob('/api/login', { json: { username: 'victim', password } })).status;
  assert.equal(status, 429);
});

test('moderation, admin, backup codes, reset', async () => {
  const carol = client();
  const json = { username: 'carol', password };
  await carol('/api/csrf');
  await carol('/api/register', { json });
  await carol('/api/login', { json });
  const id = (await carol('/api/scripts', { form: file('x.lua', 'print(1)') })).data.id;
  assert.equal((await bob(`/api/scripts/${id}`)).status, 404); // لم تتم الموافقة
  db.prepare('INSERT INTO flags VALUES (?)').run('admin:carol');
  assert.equal((await carol('/api/admin/files')).status, 403); // بدون تحقق بخطوتين

  const { secret } = (await carol('/api/2fa/setup', { json: { password } })).data;
  assert.notEqual(db.prepare("SELECT totp FROM users WHERE name = 'carol'").get().totp, secret);
  const enabled = await carol('/api/2fa/enable', { json: { code: totp(secret, Math.floor(Date.now() / 30_000)) } });
  const [first, second] = enabled.data.backupCodes;
  assert.equal((await carol(`/api/admin/files/${id}/approve`, { method: 'POST' })).status, 204);
  assert.equal((await bob(`/api/scripts/${id}`)).status, 200);
  assert.equal((await carol('/api/admin/users/bob/ban', { method: 'POST' })).status, 204);

  await carol('/api/email', { json: { email: 'c@example.com', password } });
  assert.equal((await carol('/api/email/verify', { json: { token: mails.at(-1) } })).status, 200);
  await carol('/api/forgot', { json: { username: 'carol' } });
  const reset = { token: mails.at(-1), password: 'another-long-password' };
  assert.equal((await carol('/api/reset', { json: reset })).status, 200);
  assert.equal((await carol('/api/admin/files')).status, 401); // انتهت الجلسة
  await carol('/api/csrf');
  assert.equal((await carol('/api/reset', { json: reset })).status, 400); // مرة واحدة

  const login = { username: 'carol', password: reset.password };
  assert.equal((await carol('/api/login', { json: { ...login, code: first } })).status, 200);
  assert.equal((await carol('/api/login', { json: { ...login, code: first } })).status, 401);
  assert.equal((await carol('/api/login', { json: { ...login, code: second } })).status, 200);
  await bob('/api/csrf');
  assert.equal((await bob('/api/login', { json: { username: 'bob', password } })).status, 403);
});
