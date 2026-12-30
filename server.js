import express from 'express';
import { pathToFileURL } from 'node:url';
import { protect, errorHandler, openDb, accounts, scripts, recovery, admin } from './security/index.js';

export function createApp(db = openDb(), sendMail) {
  const app = express();
  protect(app, { db });
  app.use('/api', accounts(db));
  app.use('/api', recovery(db, sendMail));
  app.use('/api/scripts', scripts(db));
  app.use('/api/admin', admin(db));
  // ضع مسارات موقعك هنا
  app.use((req, res) => res.status(404).json({ error: 'غير موجود' }));
  app.use(errorHandler);
  return app;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const port = process.env.PORT || 3000;
  createApp().listen(port, () => console.log(`http://localhost:${port}`));
}
