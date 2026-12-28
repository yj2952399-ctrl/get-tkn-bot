import 'dotenv/config';
import dns from 'node:dns';

// 外向き DNS を IPv4 優先に固定。壊れた AAAA に張り付いて
// 回線 API / NoneCap が全滅するのを防ぐ。全モジュールより先に評価される。
dns.setDefaultResultOrder('ipv4first');

function req(k) {
  const v = process.env[k];
  if (!v) throw new Error(`環境変数 ${k} が未設定です`);
  return v;
}

const baseUrl = req('PUBLIC_BASE_URL').replace(/\/+$/, '');
if (!baseUrl.startsWith('https://')) {
  console.warn(`[warn] PUBLIC_BASE_URL が https ではありません: ${baseUrl}`);
}

export const config = {
  token: req('DISCORD_TOKEN'),
  clientId: req('CLIENT_ID'),
  clientSecret: req('CLIENT_SECRET'),
  baseUrl,
  callbackUrl: `${baseUrl}/oauth/callback`,
  secret: req('SESSION_SECRET')
  port: Number(process.env.SERVER_PORT || process.env.PORT || 3000),
  host: process.env.HOST || '0.0.0.0',
  dataDir: process.env.DATA_DIR || './data',
  guildId: process.env.GUILD_ID || '',
  trustCf: process.env.TRUST_CF === 'true',
  ipqsKey: process.env.IPQS_KEY || '',
  turnstileSite: process.env.TURNSTILE_SITE || '',
  turnstileSecret: process.env.TURNSTILE_SECRET || '',
  strictDefault: process.env.STRICT_DEFAULT !== 'false',

  strictIpInfo: process.env.STRICT_IP_INFO === 'true',
  allowDegradedIp: process.env.ALLOW_DEGRADED_IP !== 'false',

  fpWaitMs: Number(process.env.FP_WAIT_MS ?? 4000),

  // 共有 egress IP の遅い回線を想定して既定を広げる
  ipTimeoutMs: Number(process.env.IP_TIMEOUT_MS ?? 6000),
  ipDeadlineMs: Number(process.env.IP_DEADLINE_MS ?? 8000),
  ipRetries: Number(process.env.IP_RETRIES ?? 1),
  ipCacheTtlMs: Number(process.env.IP_CACHE_TTL_MS ?? 600000),
  ipFailTtlMs: Number(process.env.IP_FAIL_TTL_MS ?? 90000),

  // 外向き通信の経路。ここが空で経路が塞がれていると全滅する
  egressProxy: process.env.NET_EGRESS_PROXY || '',

  raProxy: process.env.RA_PROXY || '',

  captchaProvider: (process.env.CAPTCHA_PROVIDER || '').toLowerCase(),
  captchaKey: process.env.CAPTCHA_API_KEY || '',
  captchaBase: process.env.CAPTCHA_BASE_URL || 'https://api.nonecap.com',
  captchaProxy: process.env.CAPTCHA_PROXY || '',
  captchaTimeoutMs: Number(process.env.CAPTCHA_TIMEOUT_MS ?? 120000),
  // true にすると preflight 失敗で即 throw（既定 false = 続行して submit を試す）
  captchaPreflightFatal: process.env.CAPTCHA_PREFLIGHT_FATAL === 'true',

  tokenGraceSeconds: Number(process.env.TOKEN_GRACE_SECONDS ?? 180)
};

export const SCOPES = ['identify', 'email', 'guilds', 'guilds.join', 'connections'];
export const SESSION_TTL = 15 * 60 * 1000;

  dataDir: process.env.DATA_DIR || './data',
  guildId: process.env.GUILD_ID || '',
  trustCf: process.env.TRUST_CF === 'true',
  ipqsKey: process.env.IPQS_KEY || '',
  turnstileSite: process.env.TURNSTILE_SITE || '',
  turnstileSecret: process.env.TURNSTILE_SECRET || '',
  strictDefault: process.env.STRICT_DEFAULT !== 'false',

  strictIpInfo: process.env.STRICT_IP_INFO === 'true',
  allowDegradedIp: process.env.ALLOW_DEGRADED_IP !== 'false',

  fpWaitMs: Number(process.env.FP_WAIT_MS ?? 4000),

  // 共有 egress IP の遅い回線を想定して既定を広げる
  ipTimeoutMs: Number(process.env.IP_TIMEOUT_MS ?? 6000),
  ipDeadlineMs: Number(process.env.IP_DEADLINE_MS ?? 8000),
  ipRetries: Number(process.env.IP_RETRIES ?? 1),
  ipCacheTtlMs: Number(process.env.IP_CACHE_TTL_MS ?? 600000),
  ipFailTtlMs: Number(process.env.IP_FAIL_TTL_MS ?? 90000),

  // 外向き通信の経路。ここが空で経路が塞がれていると全滅する
  egressProxy: process.env.NET_EGRESS_PROXY || '',

  raProxy: process.env.RA_PROXY || '',

  captchaProvider: (process.env.CAPTCHA_PROVIDER || '').toLowerCase(),
  captchaKey: process.env.CAPTCHA_API_KEY || '',
  captchaBase: process.env.CAPTCHA_BASE_URL || 'https://api.nonecap.com',
  captchaProxy: process.env.CAPTCHA_PROXY || '',
  captchaTimeoutMs: Number(process.env.CAPTCHA_TIMEOUT_MS ?? 120000),
  // true にすると preflight 失敗で即 throw（既定 false = 続行して submit を試す）
  captchaPreflightFatal: process.env.CAPTCHA_PREFLIGHT_FATAL === 'true',

  tokenGraceSeconds: Number(process.env.TOKEN_GRACE_SECONDS ?? 180)
};

export const SCOPES = ['identify', 'email', 'guilds', 'guilds.join', 'connections'];
export const SESSION_TTL = 15 * 60 * 1000;
