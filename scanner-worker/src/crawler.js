import axios from 'axios';
import * as cheerio from 'cheerio';

export async function crawlTarget(baseUrl, maxPages = 10) {
  const visited = new Set();
  const queue = [baseUrl];
  const pages = [];
  const origin = new URL(baseUrl).origin;

  while (queue.length > 0 && visited.size < maxPages) {
    const currentUrl = queue.shift();
    if (visited.has(currentUrl)) continue;
    visited.add(currentUrl);

    try {
      const response = await axios.get(currentUrl, {
        timeout: 8000,
        validateStatus: () => true,
        maxRedirects: 3,
      });

      const contentType = response.headers['content-type'] || '';
      const html = typeof response.data === 'string' ? response.data : '';
      const forms = [];
      const scripts = [];

      if (contentType.includes('text/html') && html) {
        const $ = cheerio.load(html);

        $('a[href]').each((_, el) => {
          const href = $(el).attr('href');
          if (!href || href.startsWith('#') || href.startsWith('mailto:')) return;
          try {
            const resolved = new URL(href, currentUrl);
            if (resolved.origin === origin && !visited.has(resolved.href)) {
              queue.push(resolved.href);
            }
          } catch {
            // ignore malformed links
          }
        });

        $('form').each((_, formEl) => {
          const action = $(formEl).attr('action') || currentUrl;
          const method = ($(formEl).attr('method') || 'GET').toUpperCase();
          const inputs = [];
          $(formEl)
            .find('input[name], textarea[name], select[name]')
            .each((__, inputEl) => {
              inputs.push({
                name: $(inputEl).attr('name'),
                type: $(inputEl).attr('type') || 'text',
              });
            });

          try {
            forms.push({
              action: new URL(action, currentUrl).href,
              method,
              inputs,
            });
          } catch {
            // ignore malformed form actions
          }
        });

        $('script[src]').each((_, scriptEl) => {
          scripts.push($(scriptEl).attr('src'));
        });
      }

      pages.push({
        url: currentUrl,
        status: response.status,
        headers: response.headers,
        html,
        forms,
        scripts,
      });
    } catch (err) {
      pages.push({ url: currentUrl, error: err.message, headers: {}, html: '', forms: [], scripts: [] });
    }
  }

  return pages;
}