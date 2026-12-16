/**
 * Interactive Visible Browser Session Recorder for Hyena.
 * Uses launchPersistentContext with an isolated temp profile (prevents existing desktop
 * SberBrowser/Chrome instance from stealing the window and exiting immediately!)
 * and waits until ALL tabs stay closed for 2.5s (preventing startup tab redirects from killing the browser!).
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { chromium } from 'playwright';

function findSystemBrowserPaths() {
  const localApp = process.env.LOCALAPPDATA || '';
  const candidates = [];
  if (process.platform === 'win32') {
    candidates.push(
      'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
      'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe',
      path.join(localApp, 'Google', 'Chrome', 'Application', 'chrome.exe'),
      'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
      'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
      path.join(localApp, 'Yandex', 'YandexBrowser', 'Application', 'browser.exe')
    );
  } else if (process.platform === 'darwin') {
    candidates.push(
      '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
      '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge',
      '/Applications/Chromium.app/Contents/MacOS/Chromium',
      '/Applications/Yandex.app/Contents/MacOS/Yandex'
    );
  } else {
    candidates.push(
      '/usr/bin/sberbrowser-browser-stable',
      '/usr/bin/sberbrowser-browser',
      '/usr/bin/google-chrome',
      '/usr/bin/google-chrome-stable',
      '/usr/bin/chromium',
      '/usr/bin/chromium-browser',
      '/usr/bin/microsoft-edge',
      '/usr/bin/yandex-browser',
      '/snap/bin/chromium'
    );
  }
  return candidates.filter((p) => p && fs.existsSync(p));
}

async function launchIsolatedPersistentContext(userDataDir, customPath) {
  const baseOpts = {
    headless: false,
    ignoreHTTPSErrors: true,
    viewport: null,
    args: [
      '--no-sandbox',
      '--disable-dev-shm-usage',
      '--no-first-run',
      '--no-default-browser-check',
      '--new-window',
    ],
  };
  const attempts = [];
  const envPath = customPath || process.env.HYENA_BROWSER_PATH || process.env.CHROME_PATH;
  if (envPath) {
    attempts.push({ label: `custom:${envPath}`, opts: { ...baseOpts, executablePath: envPath } });
  }
  for (const exe of findSystemBrowserPaths()) {
    attempts.push({ label: `system:${exe}`, opts: { ...baseOpts, executablePath: exe } });
  }
  attempts.push({ label: 'channel:chrome', opts: { ...baseOpts, channel: 'chrome' } });
  attempts.push({ label: 'channel:msedge', opts: { ...baseOpts, channel: 'msedge' } });
  attempts.push({ label: 'bundled:chromium', opts: { ...baseOpts } });

  const errors = [];
  for (const a of attempts) {
    try {
      const ctx = await chromium.launchPersistentContext(userDataDir, a.opts);
      process.stderr.write(`[Recorder] Opened persistent browser via ${a.label}\n`);
      return ctx;
    } catch (err) {
      errors.push(`${a.label}: ${err?.message?.split('\n')[0] || err}`);
    }
  }
  throw new Error(`Не удалось открыть изолированное окно браузера:\n${errors.join('\n')}`);
}

async function readStdin() {
  const chunks = [];
  for await (const chunk of process.stdin) {
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString('utf-8'));
}

async function main() {
  const cfg = await readStdin();
  const targetUrl = cfg.targetUrl;
  const roleName = cfg.role || 'admin';
  const maxSeconds = cfg.maxSeconds || 300;
  const parsedTarget = new URL(targetUrl);

  const tmpProfileDir = fs.mkdtempSync(path.join(os.tmpdir(), `hyena_rec_${roleName}_`));
  const events = [];
  let latestAuthHeaders = {};
  let latestCookieHeader = '';

  let context;
  try {
    context = await launchIsolatedPersistentContext(tmpProfileDir, cfg.browserExecutablePath);

    const refreshCookiesSnapshot = async () => {
      try {
        const cookies = await context.cookies([parsedTarget.origin]);
        if (cookies && cookies.length > 0) {
          latestCookieHeader = cookies.map((c) => `${c.name}=${c.value}`).join('; ');
        }
      } catch {
        // ignore if closing
      }
    };

    const attachPageListeners = (p) => {
      p.on('response', async (resp) => {
        try {
          const req = resp.request();
          const rtype = req.resourceType();
          if (rtype !== 'xhr' && rtype !== 'fetch' && rtype !== 'document') return;
          const u = new URL(req.url());
          if (u.hostname.toLowerCase() !== parsedTarget.hostname.toLowerCase()) return;

          const reqHeaders = req.headers();
          for (const hk of ['authorization', 'x-api-key', 'x-auth-token', 'x-csrf-token', 'x-xsrf-token']) {
            if (reqHeaders[hk]) latestAuthHeaders[hk] = reqHeaders[hk];
          }

          let postData = null;
          try {
            postData = req.postData();
          } catch {
            postData = null;
          }

          let respPreview = '';
          const ct = (resp.headers()['content-type'] || '').toLowerCase();
          if (ct.includes('json') || ct.includes('text')) {
            try {
              respPreview = (await resp.text()).slice(0, 10000);
            } catch {
              respPreview = '';
            }
          }

          events.push({
            role: roleName,
            method: req.method().toUpperCase(),
            url: `${u.origin}${u.pathname}${u.search}`,
            request_headers: reqHeaders,
            request_body: postData ? String(postData).slice(0, 8000) : null,
            request_content_type: reqHeaders['content-type'] || null,
            status_code: resp.status(),
            response_content_type: resp.headers()['content-type'] || '',
            response_preview: respPreview,
          });
          await refreshCookiesSnapshot();
        } catch {
          // ignore
        }
      });
    };

    for (const existingPage of context.pages()) {
      attachPageListeners(existingPage);
    }
    context.on('page', attachPageListeners);

    const firstPage = context.pages()[0] || (await context.newPage());
    await firstPage.goto(targetUrl, { waitUntil: 'domcontentloaded', timeout: 30000 }).catch(() => {});

    // Poll until ALL pages in context stay closed for 2.5 seconds (so startup tab swaps never kill the window!)
    const deadline = Date.now() + maxSeconds * 1000;
    let emptySince = 0;
    let contextClosed = false;
    context.on('close', () => {
      contextClosed = true;
    });

    while (!contextClosed && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 600));
      await refreshCookiesSnapshot();
      const openPages = context.pages().filter((p) => !p.isClosed());
      if (openPages.length === 0) {
        if (!emptySince) emptySince = Date.now();
        else if (Date.now() - emptySince >= 2500) break;
      } else {
        emptySince = 0;
      }
    }

    process.stdout.write(
      JSON.stringify({
        role: roleName,
        baseUrl: parsedTarget.origin,
        cookieHeader: latestCookieHeader,
        authHeaders: latestAuthHeaders,
        events,
      })
    );
  } finally {
    if (context) await context.close().catch(() => {});
    try {
      fs.rmSync(tmpProfileDir, { recursive: true, force: true });
    } catch {
      // ignore cleanup error
    }
  }
}

main().catch((err) => {
  process.stderr.write(String(err));
  process.exit(1);
});
