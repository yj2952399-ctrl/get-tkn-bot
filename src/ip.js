/**
 * 回線情報の取得。
 *  - ip-api の無料枠は HTTPS 非対応（403 "SSL unavailable"）なので http で叩く。
 *    ここが https だったため本命が常に失敗し、実質 1 系統しか生きていなかった。
 *  - 取得元は 3 系統を並列で投げ、優先順（ip-api → ipwho → ipapi.co）で採用。
 *  - 全体デッドライン（ipDeadlineMs）を設け、待ち続けない。
 *  - 全滅時は例外にせず { ok:false, degraded:true } を返す（呼び側で判定をスキップ）。
 *  - フラグ（proxy / hosting / mobile）が本当に取れたか flagsKnown で明示。
 *  - CGNAT は reason='cgnat' で区別する（モバイル回線では正常値なので
 *    「private-ip」と一括りにすると必ず落ちる）。
 *  - 失敗も短 TTL でキャッシュし、連打で API を焼かない。
 */
import { config } from './config.js';
import { isPrivateIp } from './util.js';

const FIELDS =
  'status,message,query,country,countryCode,regionName,city,district,zip,lat,lon,timezone,isp,org,as,asname,reverse,mobile,proxy,hosting';

const cache = new Map();
const TTL = 10 * 60 * 1000;
const FAIL_TTL = 60 * 1000;

const isCgnat = (ip) => /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(String(ip || ''));

async function fetchJson(url, label, ms) {
  try {
    const r = await fetch(url, {
      signal: AbortSignal.timeout(Math.max(ms, 300)),
      headers: { accept: 'application/json', 'user-agent': 'discord-verify/1.0' }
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

const torLike = (s) => /tor/i.test(String(s || ''));

/** ip-api の応答 → 共通形 */
function fromIpApi(j) {
  if (!j || j.status !== 'success') return null;
  return {
    geo: {
      country: j.country,
      countryCode: j.countryCode,
      region: j.regionName,
      city: j.city,
      district: j.district,
      zip: j.zip,
      lat: j.lat,
      lon: j.lon,
      timezone: j.timezone
    },
    net: { isp: j.isp, org: j.org, as: j.as, asname: j.asname, reverse: j.reverse },
    flags: {
      proxy: !!j.proxy || torLike(j.isp) || torLike(j.org),
      hosting: !!j.hosting,
      mobile: !!j.mobile,
      tor: torLike(j.isp) || torLike(j.org)
    }
  };
}

/** ipwho.is → 共通形（フラグは未提供） */
function fromWho(w) {
  if (!w || w.success === false || !w.country_code) return null;
  return {
    geo: {
      country: w.country,
      countryCode: w.country_code,
      region: w.region,
      city: w.city,
      lat: w.latitude,
      lon: w.longitude,
      timezone: w.timezone?.id
    },
    net: {
      isp: w.connection?.isp,
      org: w.connection?.org,
      as: w.connection?.asn ? `AS${w.connection.asn}` : undefined,
      asname: w.connection?.org
    },
    flags: null
  };
}

/** ipapi.co → 共通形（フラグは未提供） */
function fromCo(c) {
  if (!c || c.error || !c.country_code) return null;
  return {
    geo: {
      country: c.country_name,
      countryCode: c.country_code,
      region: c.region,
      city: c.city,
      zip: c.postal,
      lat: c.latitude,
      lon: c.longitude,
      timezone: c.timezone
    },
    net: { isp: c.org, org: c.org, as: c.asn ? `AS${c.asn}` : undefined },
    flags: null
  };
}

export async function lookupIp(ip) {
  if (!ip) return { ok: false, degraded: true, flagsKnown: false, reason: 'no-ip', ip };

  const priv = isPrivateIp(ip);
  const cgnat = isCgnat(ip);
  // CGNAT は引けることがあるので試す。ループバック / RFC1918 / ULA は即断。
  if (priv && !cgnat) {
    return { ok: false, degraded: true, flagsKnown: false, reason: 'private-ip', ip };
  }

  const hit = cache.get(ip);
  if (hit) {
    const ttl = hit.data?.ok ? TTL : FAIL_TTL;
    if (Date.now() - hit.at < ttl) return hit.data;
  }

  const ms = Math.max(Math.min(config.ipDeadlineMs, config.ipTimeoutMs), 300);

  // 並列。直列だと待ち時間が積み上がる。
  const [primary, second, third, pc] = await Promise.all([
    fetchJson(
      `http://ip-api.com/json/${encodeURIComponent(ip)}?fields=${FIELDS}&lang=ja`,
      'ip-api',
      ms
    ),
    fetchJson(`https://ipwho.is/${encodeURIComponent(ip)}`, 'ipwho', ms),
    fetchJson(`https://ipapi.co/${encodeURIComponent(ip)}/json/`, 'ipapi.co', ms),
    config.ipqsKey
      ? fetchJson(
          `https://proxycheck.io/v2/${encodeURIComponent(ip)}?key=${config.ipqsKey}&vpn=1&asn=1&risk=1`,
          'proxycheck',
          ms
        )
      : Promise.resolve(null)
  ]);

  const picked = fromIpApi(primary) || fromWho(second) || fromCo(third) || null;
  const doubleCheck = pc?.[ip] || null;

  if (!picked && !doubleCheck) {
    const reason = cgnat ? 'cgnat' : 'lookup-failed';
    const out = { ok: false, degraded: true, flagsKnown: false, reason, ip };
    cache.set(ip, { at: Date.now(), data: out });
    return out;
  }

  // フラグは ip-api か proxycheck で取れたときだけ「既知」とする。
  const flagsKnown = !!picked?.flags || !!doubleCheck;
  const isProxy =
    !!picked?.flags?.proxy || doubleCheck?.proxy === 'yes' || doubleCheck?.type === 'VPN';
  const isHosting = !!picked?.flags?.hosting || doubleCheck?.type === 'Hosting';
  const isTor = !!picked?.flags?.tor || doubleCheck?.type === 'TOR';
  const isMobile = !!picked?.flags?.mobile || doubleCheck?.type === 'Mobile';

  const result = {
    ok: true,
    ip,
    degraded: false,
    flagsKnown,
    isProxy,
    isHosting,
    isTor,
    isMobile,
    clean: flagsKnown ? !isProxy && !isHosting && !isTor : false,
    // 地理情報が欠けている（フラグだけ取れた）場合
    partial: !picked,
    geo: picked?.geo || {},
    net: picked?.net || {},
    raw: primary || second || third || null,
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
