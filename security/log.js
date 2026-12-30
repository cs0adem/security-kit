// سجل أحداث الحماية (بدون كلمات مرور أو رموز)
export const log = (event, req) =>
  console.warn(JSON.stringify({ time: new Date().toISOString(), event, ip: req.ip, path: req.originalUrl }));
