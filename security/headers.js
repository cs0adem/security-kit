import helmet from 'helmet';
import cors from 'cors';

// ضد XSS و Clickjacking و MIME sniffing وفرض HTTPS
export const headers = helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
      objectSrc: ["'none'"],
      baseUri: ["'self'"],
      formAction: ["'self'"],
      frameAncestors: ["'none'"],
      upgradeInsecureRequests: process.env.NODE_ENV === 'production' ? [] : null,
    },
  },
  referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
});

// فقط النطاقات المذكورة في ALLOWED_ORIGINS
export const corsGuard = cors({
  origin: (process.env.ALLOWED_ORIGINS ?? '').split(',').map((s) => s.trim()).filter(Boolean),
  credentials: true,
});
