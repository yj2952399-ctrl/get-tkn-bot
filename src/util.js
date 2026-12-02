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

const norm = (ip) => String(ip || '').trim().replace(/^::ffff:/, '').replace(/^\[|\]$/g, '');

export function clientIp(req) {
  if (config.trustCf) {
    const cf = req.headers['cf-connecting-ip'];
    if (cf) return norm(cf);
  }
  const xff = (req.headers['x-forwarded-for'] || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  const raw = (xff.length ? xff[xff.length - 1] : '')
    || req.headers['x-real-ip']
    || req.socket.remoteAddress
    || '';
  return norm(raw);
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