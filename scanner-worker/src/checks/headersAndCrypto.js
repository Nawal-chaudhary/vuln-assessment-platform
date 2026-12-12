import axios from 'axios';

export async function runHeadersAndCryptoChecks(targetUrl, rootPage) {
  const findings = [];
  const parsed = new URL(targetUrl);
  const headers = rootPage?.headers || {};

  // A04: HTTP instead of HTTPS
  if (parsed.protocol === 'http:') {
    findings.push({
      title: 'Unencrypted HTTP Transport (Missing HTTPS)',
      owaspCategory: 'A04 Cryptographic Failures',
      cweId: 'CWE-319',
      severity: 'Medium',
      endpoint: targetUrl,
      parameter: '',
      evidence: `Target served over plaintext HTTP (${parsed.protocol}) without TLS.`,
      remediation: 'Enforce HTTPS across all endpoints and redirect HTTP traffic (301) to HTTPS.',
    });
  }

  // A02: Missing Security Headers
  const requiredHeaders = [
    {
      name: 'content-security-policy',
      label: 'Content-Security-Policy (CSP)',
      severity: 'Medium',
      cwe: 'CWE-693',
      fix: 'Define a strict Content-Security-Policy header to restrict script and resource origins.',
    },
    {
      name: 'x-frame-options',
      label: 'X-Frame-Options',
      severity: 'Low',
      cwe: 'CWE-1021',
      fix: 'Set X-Frame-Options to DENY or SAMEORIGIN to prevent clickjacking.',
    },
    {
      name: 'x-content-type-options',
      label: 'X-Content-Type-Options',
      severity: 'Low',
      cwe: 'CWE-16',
      fix: 'Set X-Content-Type-Options: nosniff to prevent MIME-type sniffing.',
    },
  ];

  for (const h of requiredHeaders) {
    if (!headers[h.name]) {
      findings.push({
        title: `Missing Security Header: ${h.label}`,
        owaspCategory: 'A02 Security Misconfiguration',
        cweId: h.cwe,
        severity: h.severity,
        endpoint: targetUrl,
        parameter: h.name,
        evidence: `HTTP response did not include the "${h.name}" header.`,
        remediation: h.fix,
      });
    }
  }

  // A02: Insecure Cookie Flags
  const setCookies = headers['set-cookie'] || [];
  for (const cookie of setCookies) {
    const lower = cookie.toLowerCase();
    if (!lower.includes('httponly')) {
      findings.push({
        title: 'Session Cookie Missing HttpOnly Flag',
        owaspCategory: 'A02 Security Misconfiguration',
        cweId: 'CWE-1004',
        severity: 'Medium',
        endpoint: targetUrl,
        parameter: cookie.split('=')[0],
        evidence: `Set-Cookie header lacks HttpOnly: ${cookie.slice(0, 80)}`,
        remediation: 'Add the HttpOnly attribute to all session cookies to prevent theft via XSS.',
      });
    }
  }

  // A02: Permissive CORS Check
  try {
    const corsRes = await axios.get(targetUrl, {
      headers: { Origin: 'https://evil-attacker.example' },
      validateStatus: () => true,
      timeout: 5000,
    });
    const acao = corsRes.headers['access-control-allow-origin'];
    if (acao === '*' || acao === 'https://evil-attacker.example') {
      findings.push({
        title: 'Permissive Cross-Origin Resource Sharing (CORS)',
        owaspCategory: 'A02 Security Misconfiguration',
        cweId: 'CWE-942',
        severity: 'Medium',
        endpoint: targetUrl,
        parameter: 'Origin',
        evidence: `Server responded with Access-Control-Allow-Origin: ${acao}`,
        remediation: 'Restrict Access-Control-Allow-Origin to explicit trusted domains rather than wildcards or reflected origins.',
      });
    }
  } catch {
    // ignore connection errors
  }

  // A02: Sensitive Exposed Files
  const sensitivePaths = ['/.env', '/.git/config', '/phpinfo.php'];
  for (const path of sensitivePaths) {
    try {
      const probeUrl = new URL(path, parsed.origin).href;
      const res = await axios.get(probeUrl, { validateStatus: () => true, timeout: 4000 });
      const body = typeof res.data === 'string' ? res.data : '';
      if (
        res.status === 200 &&
        (body.includes('DB_PASSWORD') || body.includes('[core]') || body.includes('PHP Version'))
      ) {
        findings.push({
          title: `Exposed Sensitive File (${path})`,
          owaspCategory: 'A02 Security Misconfiguration',
          cweId: 'CWE-538',
          severity: 'High',
          endpoint: probeUrl,
          parameter: '',
          evidence: `HTTP 200 OK returned sensitive configuration content at ${path}.`,
          remediation: `Block public web server access to ${path} and remove secrets from the web root.`,
        });
      }
    } catch {
      // ignore
    }
  }

  return findings;
}