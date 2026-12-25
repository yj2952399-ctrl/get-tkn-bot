/**
 * 外向き通信の共通層。
 *  - NET_EGRESS_PROXY（無ければ HTTPS_PROXY / HTTP_PROXY）があれば undici の
 *    ProxyAgent をグローバルに張る。Node の fetch はこれに従う。
 *  - リトライ付き fetch（指数バックオフ）。ECONNRESET は 1 回で諦めない。
 *  - 到達性プローブ。
 *  - config.js の dns ipv4first と併用する前提。ここでは DNS を触らない。
 */
import { ProxyAgent, setGlobalDispatcher } from 'undici';

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
export const errCode = (e) => e?.cause?.code || e?.code || e?.name || String(e?.message || e);

const proxyUrl = String(
  process.env.NET_EGRESS_PROXY ||
    process.env.HTTPS_PROXY ||
    process.env.https_proxy ||
    process.env.HTTP_PROXY ||
    process.env.http_proxy ||
    process.env.ALL_PROXY ||
    ''
).trim();

export let egressProxyActive = false;

if (proxyUrl) {
  try {
    setGlobalDispatcher(new ProxyAgent(proxyUrl));
    egressProxyActive = true;
    console.log(`[net] egress proxy 経由: ${proxyUrl.replace(/\/\/[^@/]*@/, '//***@')}`);
  } catch (e) {
    console.warn(`[net] egress proxy を張れません (${errCode(e)}): ${proxyUrl}`);
  }
} else {
  console.log('[net] egress proxy 未設定（直接接続）');
}

export async function fetchRetry(url, { ms = 8000, retries = 1, backoff = 400, ...init } = {}) {
  let last = null;
  for (let i = 0; i <= retries; i++) {
    try {
      const r = await fetch(url, { ...init, signal: AbortSignal.timeout(ms) });
      if (r.status >= 500 && i < retries) {
        last = new Error(`http ${r.status}`);
        await sleep(backoff * 2 ** i);
        continue;
      }
      return r;
    } catch (e) {
      last = e;
      if (i < retries) await sleep(backoff * 2 ** i);
    }
  }
  throw last;
}

export async function probe(url, { ms = 8000, headers } = {}) {
  const started = Date.now();
  try {
    const r = await fetch(url, { signal: AbortSignal.timeout(ms), headers });
    return { url, ok: r.ok, status: r.status, ms: Date.now() - started };
  } catch (e) {
    return { url, ok: false, status: 0, ms: Date.now() - started, error: errCode(e) };
  }
}
