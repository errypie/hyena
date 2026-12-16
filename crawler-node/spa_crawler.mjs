/**
 * Optional Node.js Playwright SPA Crawler for RBAC-Atlas.
 * Reads JSON config from stdin, launches headless Chromium with per-role cookies/headers,
 * navigates seed pages & internal links, intercepts all in-scope XHR/Fetch API calls,
 * and prints discovered endpoints as JSON to stdout.
 */
import { chromium } from 'playwright';

async function readStdin() {
  const chunks = [];
  for await (const chunk of process.stdin) {
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString('utf-8'));
}

async function main() {
  const cfg = await readStdin();
  const allowedHosts = new Set((cfg.allowedHosts || []).map((h) => h.toLowerCase()));
  const baseUrl = cfg.baseUrl;
  const parsedBase = new URL(baseUrl);
  const maxPages = cfg.maxPages || 20;

  const browser = await chromium.launch({ headless: true });
  const results = [];
  const seenKey = new Set();

  try {
    for (const role of cfg.roles || []) {
      const context = await browser.newContext({
        ignoreHTTPSErrors: Boolean(cfg.ignoreHTTPSErrors),
        extraHTTPHeaders: role.headers || {},
      });

      const cookieEntries = Object.entries(role.cookies || {}).map(([name, value]) => ({
        name,
        value: String(value),
        domain: parsedBase.hostname,
        path: '/',
      }));
      if (cookieEntries.length > 0) {
        await context.addCookies(cookieEntries);
      }

      const page = await context.newPage();

      // Intercept all XHR / Fetch requests triggered by SPA code
      page.on('request', (req) => {
        const rtype = req.resourceType();
        if (rtype !== 'xhr' && rtype !== 'fetch') return;
        try {
          const u = new URL(req.url());
          if (!allowedHosts.has(u.hostname.toLowerCase())) return;
          const key = `${role.name}|${req.method()}|${u.origin}${u.pathname}`;
          if (!seenKey.has(key)) {
            seenKey.add(key);
            results.push({
              role: role.name,
              method: req.method().toUpperCase(),
              url: `${u.origin}${u.pathname}${u.search}`,
            });
          }
        } catch {
          // ignore malformed URLs
        }
      });

      const queue = (cfg.seedPaths || ['/']).map((p) => new URL(p, baseUrl).toString());
      const visited = new Set();

      while (queue.length > 0 && visited.size < maxPages) {
        const nextUrl = queue.shift();
        if (!nextUrl || visited.has(nextUrl)) continue;
        visited.add(nextUrl);

        try {
          await page.goto(nextUrl, { waitUntil: 'networkidle', timeout: 15000 });
          await page.waitForTimeout(400);

          const hrefs = await page.$$eval('a[href]', (els) =>
            els.map((el) => el.getAttribute('href')).filter(Boolean)
          );
          for (const h of hrefs) {
            try {
              const abs = new URL(h, nextUrl);
              if (allowedHosts.has(abs.hostname.toLowerCase()) && !visited.has(abs.toString())) {
                queue.push(abs.toString());
              }
            } catch {
              // skip invalid href
            }
          }
        } catch {
          // continue crawling remaining routes
        }
      }

      await context.close();
    }
  } finally {
    await browser.close();
  }

  process.stdout.write(JSON.stringify(results));
}

main().catch((err) => {
  process.stderr.write(String(err));
  process.exit(1);
});
