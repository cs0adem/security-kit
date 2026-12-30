// ضد Open Redirect: روابط داخلية فقط
export const safeRedirect = (target, fallback = '/') =>
  typeof target === 'string' && /^\/(?![/\\])[\w\-./?=&%#]*$/.test(target) ? target : fallback;

// ضد SSRF: الخادم لا يتصل إلا بالنطاقات التي تحددها
export async function safeFetch(url, allowedHosts, options = {}) {
  const u = new URL(url);
  if (u.protocol !== 'https:' || u.port || u.username || !allowedHosts.includes(u.hostname)) {
    throw new Error('عنوان غير مسموح');
  }
  return fetch(u, { signal: AbortSignal.timeout(5000), ...options, redirect: 'error' });
}
