import { z } from 'zod';

export const credentials = z.object({
  username: z.string().regex(/^[a-zA-Z0-9_]{3,30}$/).transform((s) => s.toLowerCase()),
  password: z.string().min(10).max(128),
});

export const code = z.string().regex(/^\d{6}$/);
export const loginForm = credentials.extend({ code: z.string().regex(/^(\d{6}|[0-9a-f]{16})$/).optional() });

export const validate = (schema) => (req, res, next) => {
  const result = schema.safeParse(req.body);
  if (!result.success) return res.status(400).json({ error: 'بيانات غير صالحة' });
  req.body = result.data;
  next();
};

// استعمله قبل وضع نص المستخدم داخل HTML (ضد XSS)
export const escapeHtml = (text) =>
  String(text).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
