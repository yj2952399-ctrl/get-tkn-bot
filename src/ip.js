/**
 * 回線情報の取得と、外向き到達性の診断。
 *  - ip-api の無料枠は HTTPS 非対応（403）なので http で叩く。
 *  - DNS は config.js で IPv4 優先に固定済み。
 *  - 取得元は 4 系統を並列、優先順（ip-api → ipwho → ipapi.co → ipinfo）で採用。
 *  - 全滅時は { ok:false, degraded:true } で返し、呼び側で判定をスキップ。
 *  - CGNAT は reason='cgnat' で区別（モバイル回線では正常値）。
 *  - どの候補で失敗したかを candidates に残す（/health/ip と認証ログに出る）。
 */
import { config } from './config.js';
import { isPrivateIp } from './util.js';

const FIELDS =
  'status,message,query,country,countryCode,regionName,city,district,zip,lat,lon,timezone,isp,org,as,asname,reverse,mobile,proxy,hosting';

const cache = new Map();
const TTL = 10 * 60 * 1000;
const FAIL_TTL = 60 * 1000;

const isCgnat = (ip) => /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(String(ip || ''));
const torLike = (s) => /tor/i.test(String(s || ''));
const errCode = (e) => e?.cause?.code || e?.code || e?.name || 'err';

async function fetchJson(url, label, ms, candidates) {
  try {
    const r = await fetch(url, {
      signal: AbortSignal.timeout(Math.max(ms, 300)),
      headers: { accept: 'application/json', 'user-agent': 'discord-verify/1.0' }
    });
    if (!r.ok) {
      candidates?.push(`${label}:http${r.status}`);
      console.warn(`[ip] ${label} HTTP ${r.status}`);
      return null;
    }
    const j = await r.json().catch(() => null);
    if (!j) candidates?.push(`${label}:empty`);
    return j || null;
  } catch (e) {
    candidates?.push(`${label}:${errCode(e)}`);
    console.warn(`[ip] ${label} 取得失敗: ${errCode(e)}`);
    return null;
  }
}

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

function fromInfo(i) {
  if (!i || i.bogon || !i.country) return null;
  const [lat, lon] = String(i.loc || '').split(',');
  return {
    geo: {
      country: i.country,
      countryCode: i.country,
      region: i.region,
      city: i.city,
      zip: i.postal,
      lat: lat ? Number(lat) : undefined,
      lon: lon ? Number(lon) : undefined,
      timezone: i.timezone
    },
    net: {
      isp: i.org,
      org: i.org,
      as: (i.org || '').split(' ')[0] || undefined,
      asname: i.org
    },
    flags: null
  };
}

export async function lookupIp(ip) {
  if (!ip) return { ok: false, degraded: true, flagsKnown: false, reason: 'no-ip', ip };

  const cgnat = isCgnat(ip);
  if (isPrivateIp(ip) && !cgnat) {
    return { ok: false, degraded: true, flagsKnown: false, reason: 'private-ip', ip };
  }

  const hit = cache.get(ip);
  if (hit) {
    const ttl = hit.data?.ok ? TTL : FAIL_TTL;
    if (Date.now() - hit.at < ttl) return hit.data;
  }

  const ms = Math.max(Math.min(config.ipDeadlineMs, config.ipTimeoutMs), 300);
  const candidates = [];

  const [primary, second, third, fourth, pc] = await Promise.all([
    fetchJson(
      `http://ip-api.com/json/${encodeURIComponent(ip)}?fields=${FIELDS}&lang=ja`,
      'ip-api',
      ms,
      candidates
    ),
    fetchJson(`https://ipwho.is/${encodeURIComponent(ip)}`, 'ipwho', ms, candidates),
    fetchJson(`https://ipapi.co/${encodeURIComponent(ip)}/json/`, 'ipapi.co', ms, candidates),
    fetchJson(`https://ipinfo.io/${encodeURIComponent(ip)}/json`, 'ipinfo', ms, candidates),
    config.ipqsKey
      ? fetchJson(
          `https://proxycheck.io/v2/${encodeURIComponent(ip)}?key=${config.ipqsKey}&vpn=1&asn=1&risk=1`,
          'proxycheck',
          ms,
          candidates
        )
      : Promise.resolve(null)
  ]);

  const picked = fromIpApi(primary) || fromWho(second) || fromCo(third) || fromInfo(fourth) || null;
  const doubleCheck = pc?.[ip] || null;

  if (!picked && !doubleCheck) {
    const reason = cgnat ? 'cgnat' : 'lookup-failed';
    const out = { ok: false, degraded: true, flagsKnown: false, reason, ip, candidates };
    cache.set(ip, { at: Date.now(), data: out });
    return out;
  }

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
    partial: !picked,
    geo: picked?.geo || {},
    net: picked?.net || {},
    candidates,
    raw: primary || second || third || fourth || null,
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

/* --- 外向き到達性の診断（起動時 / /health/net） ------------------------ */

export async function probe(url, { ms = 7000, headers } = {}) {
  const started = Date.now();
  try {
    const r = await fetch(url, { signal: AbortSignal.timeout(ms), headers });
    return { url, ok: r.ok, status: r.status, ms: Date.now() - started };
  } catch (e) {
    return { url, ok: false, status: 0, ms: Date.now() - started, error: errCode(e) };
  }
}

const IP_PROBES = [
  'http://ip-api.com/json/1.1.1.1?fields=status,country,isp',
  'https://ipwho.is/1.1.1.1',
  'https://ipapi.co/1.1.1.1/json/',
  'https://ipinfo.io/1.1.1.1/json'
];

export async function probeAll({ captchaKey, captchaBase } = {}) {
  const targets = [...IP_PROBES, 'https://discord.com/api/v10/gateway'];
  const results = await Promise.all(targets.map((u) => probe(u)));

  if (captchaBase) {
    results.push(
      await probe(`${captchaBase.replace(/\/+$/, '').replace(/\/v1$/, '')}/v1/me`, {
        headers: captchaKey ? { authorization: `Bearer ${captchaKey}` } : undefined
      })
    );
  }

  for (const r of results) {
    const line = `[net] ${r.ok ? 'ok ' : 'NG '} ${r.status || r.error} ${r.url} (${r.ms}ms)`;
    r.ok ? console.log(line) : console.warn(line);
  }
  return results;
}
