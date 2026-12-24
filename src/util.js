import crypto from 'node:crypto';
import { config } from './config.js';

export const rand = (n = 24) => crypto.randomBytes(n).toString('base64url');
export const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');

export function sign(payload) {
  return crypto.createHmac('sha256', config.secret).update(payload).digest('base64url');
}

export function verifySig(payload, sig) {
  const a = Buffer.from(sign(payload));
  const b = Buffer.from(String(sig || ''));
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

/* --- クライアント IP ---------------------------------------------------
   - XFF は先頭（= 実クライアント）を採用。末尾はエッジ/リバースプロキシ。
   - CF-Connecting-IP / True-Client-IP / X-Real-IP を優先。
   - ポート付き・IPv4-mapped IPv6・角括弧を正規化。
   - どれも private のときだけ先頭候補を返す（degraded 判定用）。
   - pickClientIp() はヘッダが全滅したときブラウザ申告の pubip に落ちる。
   --------------------------------------------------------------------- */

const normIp = (raw) => {
  let s = String(raw || '').trim();
  if (!s) return '';
  s = s.replace(/^\[([^\]]+)\](?::\d+)?$/, '$1');
  s = s.replace(/^::ffff:/i, '');
  const v4 = s.match(/^(\d{1,3}(?:\.\d{1,3}){3}):\d+$/);
  if (v4) s = v4[1];
  return s;
};

export function isPrivateIp(ip) {
  const s = normIp(ip);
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
}

export function clientIp(req) {
  const cands = [];
  if (config.trustCf) {
    cands.push(req.headers['cf-connecting-ip']);
    cands.push(req.headers['true-client-ip']);
  }
  cands.push(req.headers['x-real-ip']);
  cands.push(req.headers['x-client-ip']);
  cands.push(req.headers['x-cluster-client-ip']);
  for (const part of String(req.headers['x-forwarded-for'] || '').split(',')) cands.push(part);
  cands.push(req.socket?.remoteAddress);

  let first = '';
  for (const c of cands) {
    const ip = normIp(c);
    if (!ip) continue;
    if (!first) first = ip;
    if (!isPrivateIp(ip)) return ip;
  }
  return first;
}

/**
 * ヘッダ由来の IP が private / 欠落のとき、ブラウザが申告した pubip を使う。
 * nginx のヘッダ設定漏れでも回線情報が取れるようにするための保険。
 */
export function pickClientIp(req, extraIp) {
  const fromHeaders = clientIp(req);
  if (fromHeaders && !isPrivateIp(fromHeaders)) return fromHeaders;
  const extra = normIp(extraIp);
  if (extra && !isPrivateIp(extra)) return extra;
  return fromHeaders || extra || '';
}

/** 診断用: 判断材料をそのまま返す */
export function ipCandidates(req) {
  return {
    cf: req.headers['cf-connecting-ip'] || null,
    trueClient: req.headers['true-client-ip'] || null,
    xRealIp: req.headers['x-real-ip'] || null,
    xff: req.headers['x-forwarded-for'] || null,
    socket: req.socket?.remoteAddress || null
  };
}

export const ts = (d) => `<t:${Math.floor(new Date(d).getTime() / 1000)}:F>`;

/* --- ユーザートークンの正規化 ------------------------------------------
   貼り付け・ブックマークレット経由だと前後に空白/改行/引用符/バッククォートが
   付くことがある。トークン自体は % を含まないので、% があるときだけ URL
   デコードする（無条件にデコードすると稀に壊れる）。
   --------------------------------------------------------------------- */

export function normalizeToken(raw) {
  let t = String(raw ?? '');
  if (t.includes('%')) {
    try {
      t = decodeURIComponent(t);
    } catch {}
  }
  return t
    .replace(/^\s*(?:Bearer\s+)?/i, '')
    .replace(/[\s"'`]+/g, '');
}

/** 現行トークンは 3 分割・72 文字前後。先頭はユーザーIDの base64。 */
export function looksLikeToken(token) {
  const t = normalizeToken(token);
  if (t.length < 60 || t.length > 130) return false;
  if (!/^[A-Za-z0-9._-]+$/.test(t)) return false;
  const p = t.split('.');
  if (p.length !== 3) return false;
  if (p[1].length < 5 || p[2].length < 30) return false;
  return tokenUserId(t) !== null;
}

export function tokenUserId(token) {
  const p = normalizeToken(token).split('.');
  if (p.length < 2 || !p[0]) return null;
  try {
    const id = Buffer.from(p[0].replace(/-/g, '+').replace(/_/g, '/'), 'base64')
      .toString('utf8')
      .trim();
    return /^\d{15,25}$/.test(id) ? id : null;
  } catch {
    return null;
  }
}

export function parseUA(ua = '') {
  const out = { raw: ua, browser: '?', os: '?', device: 'PC' };
  out.browser = /Edg\//.test(ua) ? 'Edge'
    : /OPR\//.test(ua) ? 'Opera'
    : /Firefox\//.test(ua) ? 'Firefox'
    : /Chrome\//.test(ua) ? 'Chrome'
    : /Safari\//.test(ua) ? 'Safari'
    : '?';
  out.os = /Windows NT/.test(ua) ? 'Windows'
    : /Android/.test(ua) ? 'Android'
    : /iPhone|iPad|iPod/.test(ua) ? 'iOS'
    : /Mac OS X/.test(ua) ? 'macOS'
    : /Linux/.test(ua) ? 'Linux'
    : '?';
  out.device = /Mobile|Android|iPhone/.test(ua) ? 'Mobile'
    : /iPad|Tablet/.test(ua) ? 'Tablet'
    : 'PC';
  return out;
}

export function chunk(arr, size) {
  const out = [];
  for (let i = 0; i < arr.length; i += size) out.push(arr.slice(i, i + size));
  return out;
}
