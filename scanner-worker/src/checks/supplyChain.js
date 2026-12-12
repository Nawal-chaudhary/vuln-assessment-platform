import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const cveDataset = JSON.parse(
  fs.readFileSync(path.join(__dirname, '../data/cveDataset.json'), 'utf8')
);

export function runSupplyChainChecks(targetUrl, pages) {
  const findings = [];
  const seen = new Set();

  for (const page of pages) {
    const serverHeader = page.headers?.['server'];
    const poweredBy = page.headers?.['x-powered-by'];

    if (poweredBy && !seen.has(`xpb:${poweredBy}`)) {
      seen.add(`xpb:${poweredBy}`);
      findings.push({
        title: `Technology Stack Version Disclosure (${poweredBy})`,
        owaspCategory: 'A03 Software Supply Chain Failures',
        cweId: 'CWE-200',
        severity: 'Low',
        endpoint: page.url,
        parameter: 'X-Powered-By',
        evidence: `X-Powered-By header exposes runtime version: "${poweredBy}"`,
        remediation: 'Disable or strip the X-Powered-By response header in production server settings.',
      });
    }

    if (serverHeader && /\d+\.\d+/.test(serverHeader) && !seen.has(`srv:${serverHeader}`)) {
      seen.add(`srv:${serverHeader}`);
      findings.push({
        title: `Web Server Version Fingerprinted (${serverHeader})`,
        owaspCategory: 'A03 Software Supply Chain Failures',
        cweId: 'CWE-200',
        severity: 'Info',
        endpoint: page.url,
        parameter: 'Server',
        evidence: `Server header discloses software version: "${serverHeader}"`,
        remediation: 'Configure the web server to suppress detailed version banners.',
      });
    }

    for (const src of page.scripts || []) {
      for (const entry of cveDataset) {
        const regex = new RegExp(entry.pattern, 'i');
        if (regex.test(src) && !seen.has(`${entry.cve}:${src}`)) {
          seen.add(`${entry.cve}:${src}`);
          findings.push({
            title: `Outdated Component: ${entry.library} (${entry.cve})`,
            owaspCategory: 'A03 Software Supply Chain Failures',
            cweId: 'CWE-1104',
            severity: entry.severity,
            endpoint: page.url,
            parameter: src,
            evidence: `Script reference "${src}" matched ${entry.cve}: ${entry.description}`,
            remediation: entry.remediation,
          });
        }
      }
    }
  }

  return findings;
}