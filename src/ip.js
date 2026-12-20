/**
 * 変更点:
 *  - ip-api を http から https に変更（80 番遮断・低速回線で落ちないように）
 *  - 取得元を 3 系統並列（ip-api / ipwho.is / proxycheck）にし、単一障害点を排除
 *  - 全体デッドライン（ipDeadlineMs）を設け、待ち続けない
 *  - 全滅時は例外にせず { ok:false, degraded:true } を返す（呼び側で判定をスキップ）
 *  - フラグ（proxy / hosting / mobile）が本当に取れたか flagsKnown で明示
 *  - 失敗も短 TTL でキャッシュし、連打で API を焼かない
 *  - プライベート IP / CGNAT / ULA は取得対象外として即 degraded
 */
import { config } from './config.js';

const FIELDS =
  'status,message,query,country,countryCode,regionName,city,district,zip,lat,lon,timezone,isp,org,as,asname,reverse,mobile,proxy,hosting';

const cache = new Map();
const TTL = 10 * 60 * 1000;
const FAIL_TTL = 60 * 1000;

const isPrivate = (ip) => {
  const s = String(ip || '');
  if (!s) return true;
  if (s === '::1' || s === '127.0.0.1' || s === 'localhost') return true;
  if (/^10\./.test(s)) return true;
  if (/^192\.168\./.test(s)) return true;
  if (/^172\.(1[6-9]|2\d|3[01])\./.test(s)) return true;
  if (/^169\.254\./.test(s)) return true;
  if (/^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(s)) return true; // CGNAT
  if (/^f[cd][0-9a-f]{2}:/i.test(s)) return true; // ULA
  if (/^fe80:/i.test(s)) return true; // link local
  return false;
};

/** 1 系統ぶんの取得。https 前提・単発・失敗は null */
async function fetchJson(url, label, ms) {
  try {
    const r = await fetch(url, {
      signal: AbortSignal.timeout(Math.max(ms, 300)),
      headers: { accept: 'application/json' }
    });
    if (!r.ok) {
      console.warn(`[ip] ${label} HTTP ${r.status}`);
      return null;
    }
    const j = await r.json().catch(() => null);
    return j || null;
  } catch (e) {
    console.warn(`[ip] ${label} 取得失敗: ${e?.message || e}`);
    return null;
  }
}

/** ipwho.is の応答を ip-api 互換の形に寄せる（geo/net のみ・フラグは未取得） */
function whoToIpApi(w) {
  return {
    status: 'success',
    query: w.ip,
    country: w.country,
    countryCode: w.country_code,
    regionName: w.region,
    city: w.city,
    lat: w.latitude,
    lon: w.longitude,
    timezone: w.timezone?.id,
    isp: w.connection?.isp,
    org: w.connection?.org,
    as: w.connection?.asn ? `AS${w.connection.asn}` : undefined,
    asname: w.connection?.org,
    mobile: undefined,
    proxy: undefined,
    hosting: undefined
  };
}

export async function lookupIp(ip) {
  if (!ip) return { ok: false, degraded: true, flagsKnown: false, reason: 'no-ip', ip };
  if (isPrivate(ip)) {
    return { ok: false, degraded: true, flagsKnown: false, reason: 'private-ip', ip };
  }

  const hit = cache.get(ip);
  if (hit) {
    const ttl = hit.data?.ok ? TTL : FAIL_TTL;
    if (Date.now() - hit.at < ttl) return hit.data;
  }

  const ms = Math.max(Math.min(config.ipDeadlineMs, config.ipTimeoutMs), 300);

  // 本命と補助を並列で投げる（直列だと待ち時間が積み上がる）
  const [primary, second, third] = await Promise.all([
    fetchJson(`https://ip-api.com/json/${encodeURIComponent(ip)}?fields=${FIELDS}&lang=ja`, 'ip-api', ms),
    fetchJson(`https://ipwho.is/${encodeURIComponent(ip)}`, 'ipwho', ms),
    config.ipqsKey
      ? fetchJson(
          `https://proxycheck.io/v2/${encodeURIComponent(ip)}?key=${config.ipqsKey}&vpn=1&asn=1&risk=1`,
          'proxycheck',
          ms
        )
      : Promise.resolve(null)
  ]);

  const data =
    primary && primary.status === 'success'
      ? primary
      : second && second.success !== false && second.country_code
        ? whoToIpApi(second)
        : null;

  const doubleCheck = third?.[ip] || null;

  // 全滅 → 例外にせず degraded。呼び側で「判定不能なので通す」に倒す
  if (!data && !doubleCheck) {
    const out = { ok: false, degraded: true, flagsKnown: false, reason: 'lookup-failed', ip };
    cache.set(ip, { at: Date.now(), data: out });
    return out;
  }

  const flagsKnown = !!(primary?.status === 'success' || doubleCheck);

  const isProxy = !!primary?.proxy || doubleCheck?.proxy === 'yes' || doubleCheck?.type === 'VPN';
  const isHosting = !!primary?.hosting || doubleCheck?.type === 'Hosting';
  const isTor =
    /tor/i.test(primary?.isp || '') || /tor/i.test(primary?.org || '') || doubleCheck?.type === 'TOR';
  const isMobile = !!primary?.mobile || doubleCheck?.type === 'Mobile';

  const result = {
    ok: true,
    ip,
    degraded: false,
    flagsKnown,
    // フラグが取れていない場合は false 固定にせず、判定側でスキップさせる
    isProxy,
    isHosting,
    isTor,
    isMobile,
    clean: flagsKnown ? !isProxy && !isHosting && !isTor : false,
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
    raw: primary,
    doubleCheck
  };

  cache.set(ip, { at: Date.now(), data: result });
  if (cache.size > 5000) {
    for (const [k, v] of cache) {
      const ttl = v.data?.ok ? TTL : FAIL_TTL;
      if (Date.now() - v.at > ttl) cache.delete(k);
    }
  }
  return result;
}
