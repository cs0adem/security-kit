import { DatabaseSync } from 'node:sqlite';
import { mkdirSync } from 'node:fs';
import path from 'node:path';
import session from 'express-session';

// كل الاستعلامات محضّرة بعلامات ? (ضد SQL Injection)
export function openDb(file = process.env.DB_FILE || 'storage/app.db') {
  if (file !== ':memory:') mkdirSync(path.dirname(file), { recursive: true });
  const db = new DatabaseSync(file);
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (name TEXT PRIMARY KEY, hash TEXT NOT NULL, totp TEXT,
      totp_on INTEGER NOT NULL DEFAULT 0, last_step INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS files (id TEXT PRIMARY KEY, owner TEXT NOT NULL, size INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS sessions (sid TEXT PRIMARY KEY, data TEXT NOT NULL, expires INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS flags (name TEXT PRIMARY KEY);
    CREATE TABLE IF NOT EXISTS emails (user TEXT PRIMARY KEY, email TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS tokens (hash TEXT PRIMARY KEY, user TEXT NOT NULL, kind TEXT NOT NULL, data TEXT, expires INTEGER NOT NULL);
  `);
  return db;
}

export const hasFlag = (db, name) => Boolean(db.prepare('SELECT 1 FROM flags WHERE name = ?').get(name));
export const endSessions = (db, user) =>
  db.prepare("DELETE FROM sessions WHERE json_extract(data, '$.user') = ?").run(user);

export class SqliteStore extends session.Store {
  constructor(db) {
    super();
    this.db = db;
  }
  run(callback, work) {
    let result;
    try {
      result = work();
    } catch (error) {
      return callback?.(error);
    }
    callback?.(null, result);
  }
  get(sid, callback) {
    this.run(callback, () => {
      const row = this.db.prepare('SELECT data FROM sessions WHERE sid = ? AND expires > ?').get(sid, Date.now());
      return row ? JSON.parse(row.data) : null;
    });
  }
  set(sid, data, callback) {
    this.run(callback, () => {
      this.db.prepare('DELETE FROM sessions WHERE expires <= ?').run(Date.now());
      const expires = new Date(data.cookie.expires).getTime();
      this.db.prepare('INSERT OR REPLACE INTO sessions VALUES (?, ?, ?)').run(sid, JSON.stringify(data), expires);
    });
  }
  destroy(sid, callback) {
    this.run(callback, () => void this.db.prepare('DELETE FROM sessions WHERE sid = ?').run(sid));
  }
}
