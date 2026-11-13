/** Locate a Chromium binary for Playwright without downloading a browser. */
import { access } from 'node:fs/promises';
import { constants } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';

const exists = async (path) => {
  try {
    await access(path, constants.X_OK);
    return true;
  } catch {
    return false;
  }
};

export async function findChromium() {
  const candidates = [
    process.env.CHROME_PATH,
    join(homedir(), '.local/bin/chromium'),
    join(homedir(), '.nix-profile/bin/chromium'),
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser',
    '/usr/bin/google-chrome',
    '/usr/bin/google-chrome-stable',
    '/snap/bin/chromium',
  ].filter(Boolean);
  for (const path of candidates) {
    if (await exists(path)) return path;
  }
  const cache = join(homedir(), '.cache/ms-playwright');
  try {
    const { readdir } = await import('node:fs/promises');
    const entries = await readdir(cache);
    for (const entry of entries.filter((name) => name.startsWith('chromium-')).sort().reverse()) {
      for (const relative of ['chrome-linux/chrome', 'chrome-linux64/chrome']) {
        const path = join(cache, entry, relative);
        if (await exists(path)) return path;
      }
    }
  } catch {
    // no Playwright cache
  }
  throw new Error('Chromium not found. Set CHROME_PATH or install Chromium/Playwright browsers.');
}
