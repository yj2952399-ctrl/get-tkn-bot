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
   貼り付け・ブックマークレット経由だと前後に空白/改行/引用符が付くことがある。
   また Discord はトークン形式を変更するので、形式判定は「明らかに壊れて
   いる物だけ落とす」方針にして、正当性は API 側で確かめる。
   --------------------------------------------------------------------- */

export function normalizeToken(raw) {
  let t = String(raw ?? '');
  try {
    t = decodeURIComponent(t);
  } catch {}
  return t.replace(/^\s*(?:Bearer\s+)?/i, '').replace(/[\s"']+/g, '');
}

export function looksLikeToken(token) {
  const t = normalizeToken(token);
  if (t.length < 40 || t.length > 400) return false;
  if (!/^[A-Za-z0-9._-]+$/.test(t)) return false;
  // 現行は 3 分割。将来 2 分割になっても通るように >= 2 で判定する
  return t.split('.').length >= 2;
}

export function tokenUserId(token) {
  const p = normalizeToken(token).split('.');
  if (p.length < 2 || !p[0]) return null;
  try {
    const id = Buffer.from(p[0].replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8');
    return /^\d{15,25}$/.test(id.trim()) ? id.trim() : null;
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