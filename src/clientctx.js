/**
 * Discord Web クライアントの「らしさ」を作る。
 * fingerprint + クッキーを同一 IP で取得・再利用して captcha の発生率を下げる。
 */
const UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

export const UA_STRING = UA;

const SUPER = {
  os: 'Windows',
  browser: 'Chrome',
  device: '',
  system_locale: 'ja-JP',
  browser_user_agent: UA,
  browser_version: '131.0.0.0',
  os_version: '10',
  referrer: '',
  referring_domain: '',
  referrer_current: '',
  referring_domain_current: '',
  release_channel: 'stable',
  client_build_number: 354000,
  client_event_source: null
};

const superProps = () => Buffer.from(JSON.stringify(SUPER)).toString('base64');

const baseHeaders = () => ({
  accept: '*/*',
  'accept-language': 'ja-JP,ja;q=0.9,en-US;q=0.8,en;q=0.7',
  'content-type': 'application/json',
  origin: 'https://discord.com',
  referer: 'https://discord.com/',
  'user-agent': UA,
  'x-discord-locale': 'ja-JP',
  'x-discord-timezone': 'Asia/Tokyo',
  'x-debug-options': 'bugReporterEnabled',
  'x-super-properties': superProps(),
  'sec-ch-ua': '"Chromium";v="131", "Not_A Brand";v="24", "Google Chrome";v="131"',
  'sec-ch-ua-mobile': '?0',
  'sec-ch-ua-platform': '"Windows"',
  'sec-fetch-dest': 'empty',
  'sec-fetch-mode': 'cors',
  'sec-fetch-site': 'same-origin'
});

const TTL = 30 * 60 * 1000;
let ctx = null;

async function fetchContext(dispatcher) {
  const jar = {};
  let fingerprint = null;

  for (const method of ['POST', 'GET']) {
    try {
      const r = await fetch('https://discord.com/api/v9/auth/fingerprint', {
        method,
        headers: baseHeaders(),
        ...(method === 'POST' ? { body: '{}' } : {}),
        ...(dispatcher ? { dispatcher } : {})
      });

      const raw =
        r.headers.getSetCookie?.() ??
        (r.headers.get('set-cookie') ? [r.headers.get('set-cookie')] : []);
      for (const c of raw) {
        const first = String(c).split(';')[0];
        const i = first.indexOf('=');
        if (i > 0) jar[first.slice(0, i).trim()] = first.slice(i + 1).trim();
      }

      if (r.ok) {
        const j = await r.json().catch(() => null);
        if (j?.fingerprint) {
          fingerprint = j.fingerprint;
          break;
        }
      }
    } catch {}
  }

  return { fingerprint, cookies: jar, at: Date.now() };
}

export async function getClientContext(dispatcher, { force = false } = {}) {
  if (!force && ctx && Date.now() - ctx.at < TTL) return ctx;
  ctx = await fetchContext(dispatcher);
  if (!ctx.fingerprint) console.warn('[ctx] fingerprint 取得失敗（ヘッダのみで続行）');
  return ctx;
}

export async function buildLoginHeaders(dispatcher) {
  const h = baseHeaders();
  const c = await getClientContext(dispatcher).catch(() => null);
  if (c?.fingerprint) h['x-fingerprint'] = c.fingerprint;
  const cookie = c ? Object.entries(c.cookies).map(([k, v]) => `${k}=${v}`).join('; ') : '';
  if (cookie) h.cookie = cookie;
  return h;
}