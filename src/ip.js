import { config } from './config.js';

const FIELDS =
  'status,message,query,country,countryCode,regionName,city,district,zip,lat,lon,timezone,isp,org,as,asname,reverse,mobile,proxy,hosting';

const cache = new Map();
const TTL = 10 * 60 * 1000;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/**
 * タイムアウト付きで JSON を取得する。
 * 低速回線・一時的な失敗に備えて指数バックオフで再試行する。
 * 全滅した場合は null を返す（例外は投げない）。
 */
async function fetchJson(url, label) {
  for (let i = 0; i < config.ipRetries; i++) {
    try {
      const r = await fetch(url, { signal: AbortSignal.timeout(config.ipTimeoutMs) });
      if (r.ok) {
        const j = await r.json().catch(() => null);
        if (j) return j;
      }
    } catch (e) {
      if (i === config.ipRetries - 1) {
        console.warn(`[ip] ${label} 取得失敗: ${e?.message || e}`);
      }
    }
    if (i < config.ipRetries - 1) await sleep(300 * (i + 1));
  }
  return null;
}

export async function lookupIp(ip) {
  if (!ip) return { ok: false, reason: 'no-ip', ip };

  const hit = cache.get(ip);
  if (hit && Date.now() - hit.at < TTL) return hit.data;

  // 本命と二重チェックを並列で投げる（直列だと遅い回線で待ち時間が倍になる）
  const [primary, second] = await Promise.all([
    fetchJson(
      `http://ip-api.com/json/${encodeURIComponent(ip)}?fields=${FIELDS}&lang=ja`,
      'ip-api'
    ),
    config.ipqsKey
      ? fetchJson(
          `https://proxycheck.io/v2/${encodeURIComponent(ip)}?key=${config.ipqsKey}&vpn=1&asn=1&risk=1`,
          'proxycheck'
        )
      : Promise.resolve(null)
  ]);

  const data = primary && primary.status === 'success' ? primary : null;
  const doubleCheck = second?.[ip] || null;

  // どちらのソースも駄目なときだけ「取得失敗」扱い
  if (!data && !doubleCheck) {
    return { ok: false, reason: 'lookup-failed', ip, raw: primary };
  }

  const isProxy = !!data?.proxy || doubleCheck?.proxy === 'yes' || doubleCheck?.type === 'VPN';
  const isHosting = !!data?.hosting || doubleCheck?.type === 'Hosting';
  const isTor =
    /tor/i.test(data?.isp || '') || /tor/i.test(data?.org || '') || doubleCheck?.type === 'TOR';
  const isMobile = !!data?.mobile || doubleCheck?.type === 'Mobile';

  const result = {
    ok: true,
    ip,
    isProxy,
    isHosting,
    isTor,
    isMobile,
    clean: !isProxy && !isHosting && !isTor,
    // 片方のソースだけで判定した場合は true（地理情報が欠ける）
    partial: !data,
    geo: {
      country: data?.country,
      countryCode: data?.countryCode,
      region: data?.regionName,
      city: data?.city,
      district: data?.district,
      zip: data?.zip,
      lat: data?.lat,
      lon: data?.lon,
      timezone: data?.timezone
    },
    net: {
      isp: data?.isp,
      org: data?.org,
      as: data?.as,
      asname: data?.asname,
      reverse: data?.reverse
    },
    raw: data,
    doubleCheck
  };

  cache.set(ip, { at: Date.now(), data: result });
  if (cache.size > 5000) {
    for (const [k, v] of cache) {
      if (Date.now() - v.at > TTL) cache.delete(k);
    }
  }
  return result;
}
