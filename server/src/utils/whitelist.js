const ALLOWED_HOSTS = new Set([
  'localhost',
  '127.0.0.1',
  'dvwa',
  'juice-shop',
  'fyp_dvwa',
  'fyp_juice_shop',
]);

const ALLOWED_PORTS = new Set(['', '80', '3000', '8081', '8082']);

export function validateTargetUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { valid: false, reason: 'Invalid URL format. Include http:// or https://' };
  }

  if (!['http:', 'https:'].includes(parsed.protocol)) {
    return { valid: false, reason: 'Only HTTP and HTTPS protocols are permitted.' };
  }

  const hostname = parsed.hostname.toLowerCase();
  if (!ALLOWED_HOSTS.has(hostname)) {
    return {
      valid: false,
      reason: `Target host "${hostname}" is blocked by the ethical lab whitelist.`,
    };
  }

  if (!ALLOWED_PORTS.has(parsed.port)) {
    return {
      valid: false,
      reason: `Port "${parsed.port}" is not on the approved lab port list (80, 3000, 8081, 8082).`,
    };
  }

  return { valid: true, normalizedUrl: parsed.href };
}