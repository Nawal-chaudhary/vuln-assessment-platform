import axios from 'axios';

const XSS_MARKER = '<x-fyp7f3a>';
const CMD_MARKER = 'FYP7F3A_CMD_OK';

export async function runInjectionAndAccessChecks(pages) {
  const findings = [];
  const testedTargets = new Set();

  for (const page of pages) {
    // 1. Test URL query parameters
    const urlObj = new URL(page.url);
    for (const [param] of urlObj.searchParams.entries()) {
      const key = `${urlObj.origin}${urlObj.pathname}:${param}`;
      if (testedTargets.has(key)) continue;
      testedTargets.add(key);

      // Reflected XSS check
      const xssUrl = new URL(page.url);
      xssUrl.searchParams.set(param, XSS_MARKER);
      try {
        const res = await axios.get(xssUrl.href, { validateStatus: () => true, timeout: 5000 });
        if (typeof res.data === 'string' && res.data.includes(XSS_MARKER)) {
          findings.push({
            title: `Reflected Cross-Site Scripting (XSS) in "${param}"`,
            owaspCategory: 'A05 Injection',
            cweId: 'CWE-79',
            severity: 'High',
            endpoint: urlObj.pathname,
            parameter: param,
            evidence: `Unescaped marker "${XSS_MARKER}" reflected in HTML response at ${xssUrl.href}`,
            remediation: 'Apply context-aware HTML output encoding and enforce a strong Content-Security-Policy.',
          });
        }
      } catch { /* ignore */ }

      // Error-based SQL Injection check
      const sqliUrl = new URL(page.url);
      sqliUrl.searchParams.set(param, `'`);
      try {
        const res = await axios.get(sqliUrl.href, { validateStatus: () => true, timeout: 5000 });
        const body = typeof res.data === 'string' ? res.data : '';
        if (/SQL syntax|mysql_fetch|You have an error in your SQL|SQLite3::|ORA-\d{5}/i.test(body)) {
          findings.push({
            title: `Error-Based SQL Injection in "${param}"`,
            owaspCategory: 'A05 Injection',
            cweId: 'CWE-89',
            severity: 'Critical',
            endpoint: urlObj.pathname,
            parameter: param,
            evidence: `Database error signature triggered by single-quote probe on parameter "${param}".`,
            remediation: 'Use parameterised queries (prepared statements) for all database operations.',
          });
        }
      } catch { /* ignore */ }

      // Path Traversal check
      const traversalUrl = new URL(page.url);
      traversalUrl.searchParams.set(param, '../../../../etc/passwd');
      try {
        const res = await axios.get(traversalUrl.href, { validateStatus: () => true, timeout: 5000 });
        const body = typeof res.data === 'string' ? res.data : '';
        if (body.includes('root:x:0:0:')) {
          findings.push({
            title: `Path Traversal / Local File Inclusion in "${param}"`,
            owaspCategory: 'A01 Broken Access Control',
            cweId: 'CWE-22',
            severity: 'Critical',
            endpoint: urlObj.pathname,
            parameter: param,
            evidence: `System file signature "root:x:0:0:" returned via traversal payload on "${param}".`,
            remediation: 'Validate file paths against an allowlist and resolve canonical paths within a fixed base directory.',
          });
        }
      } catch { /* ignore */ }

      // Lab SSRF Canary check
      if (/url|uri|dest|redirect|link|host|fetch/i.test(param)) {
        const ssrfUrl = new URL(page.url);
        ssrfUrl.searchParams.set(param, 'http://127.0.0.1:8082/');
        try {
          const res = await axios.get(ssrfUrl.href, { validateStatus: () => true, timeout: 5000 });
          const body = typeof res.data === 'string' ? res.data : '';
          if (body.includes('OWASP Juice Shop')) {
            findings.push({
              title: `Server-Side Request Forgery (SSRF) in "${param}"`,
              owaspCategory: 'A01 Broken Access Control',
              cweId: 'CWE-918',
              severity: 'High',
              endpoint: urlObj.pathname,
              parameter: param,
              evidence: `Internal lab service content returned when loopback URL was supplied to "${param}".`,
              remediation: 'Block requests to private/loopback IP ranges and enforce a strict domain allowlist.',
            });
          }
        } catch { /* ignore */ }
      }
    }

    // 2. Test HTML Forms (GET/POST)
    for (const form of page.forms || []) {
      for (const input of form.inputs) {
        if (!input.name || input.type === 'hidden' || input.type === 'submit') continue;
        const formKey = `form:${form.action}:${input.name}`;
        if (testedTargets.has(formKey)) continue;
        testedTargets.add(formKey);

        const payloadData = { [input.name]: `${XSS_MARKER}; echo ${CMD_MARKER}` };
        try {
          const res =
            form.method === 'POST'
              ? await axios.post(form.action, new URLSearchParams(payloadData).toString(), {
                  headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
                  validateStatus: () => true,
                  timeout: 5000,
                })
              : await axios.get(form.action, {
                  params: payloadData,
                  validateStatus: () => true,
                  timeout: 5000,
                });

          const body = typeof res.data === 'string' ? res.data : '';
          if (body.includes(XSS_MARKER)) {
            findings.push({
              title: `Form Cross-Site Scripting (XSS) in "${input.name}"`,
              owaspCategory: 'A05 Injection',
              cweId: 'CWE-79',
              severity: 'High',
              endpoint: new URL(form.action).pathname,
              parameter: input.name,
              evidence: `Unescaped XSS marker returned after submitting ${form.method} form to ${form.action}.`,
              remediation: 'Sanitise and HTML-encode all user-supplied form inputs before rendering.',
            });
          }
          if (body.includes(CMD_MARKER)) {
            findings.push({
              title: `OS Command Injection in "${input.name}"`,
              owaspCategory: 'A05 Injection',
              cweId: 'CWE-78',
              severity: 'Critical',
              endpoint: new URL(form.action).pathname,
              parameter: input.name,
              evidence: `Command echo marker "${CMD_MARKER}" appeared in response from ${form.action}.`,
              remediation: 'Avoid shell execution with user input; use safe APIs or strict argument arrays.',
            });
          }
        } catch { /* ignore */ }
      }
    }
  }

  return findings;
}