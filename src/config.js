import 'dotenv/config';

function req(k) {
  const v = process.env[k];
  if (!v) throw new Error(`環境変数 ${k} が未設定です`);
  return v;
}

const baseUrl = req('PUBLIC_BASE_URL').replace(/\/+$/, '');
if (!baseUrl.startsWith('https://')) {
  console.warn(`[warn] PUBLIC_BASE_URL が https ではありません: ${baseUrl}`);
}
if (baseUrl.endsWith('/')) {
  console.warn('[warn] PUBLIC_BASE_URL の末尾スラッシュを除去しました');
}

export const config = {
  token: req('DISCORD_TOKEN'),
  clientId: req('CLIENT_ID'),
  clientSecret: req('CLIENT_SECRET'),
  baseUrl,
  callbackUrl: `${baseUrl}/oauth/callback`,
  secret: req('SESSION_SECRET'),
  port: Number(process.env.PORT || 3000),
  host: process.env.HOST || '127.0.0.1',
  dataDir: process.env.DATA_DIR || './data',
  guildId: process.env.GUILD_ID || '',
  trustCf: process.env.TRUST_CF === 'true',
  ipqsKey: process.env.IPQS_KEY || '',
  turnstileSite: process.env.TURNSTILE_SITE || '',
  turnstileSecret: process.env.TURNSTILE_SECRET || '',
  strictDefault: process.env.STRICT_DEFAULT !== 'false',

  // 端末側の指紋（回線情報を含む）の送信を待つ最大時間
  fpWaitMs: Number(process.env.FP_WAIT_MS ?? 8000),

  // 回線情報 API のタイムアウト / 試行回数
  ipTimeoutMs: Number(process.env.IP_TIMEOUT_MS ?? 3000),
  ipRetries: Math.max(Number(process.env.IP_RETRIES ?? 3), 1),

  // リモート認証ゲートウェイ / ログイン POST をプロキシ経由にする場合
  // 例: http://user:pass@host:port
  raProxy: process.env.RA_PROXY || '',

  // hCaptcha ソルバー（captcha-required 対策）
  // CAPTCHA_PROVIDER = '2captcha' | 'capsolver' | 'yescaptcha' | 'nonecap'
  // CAPTCHA_API_KEY  = 各サービスのキー（nonecap は nc_live_...）
  captchaProvider: (process.env.CAPTCHA_PROVIDER || '').toLowerCase(),
  captchaKey: process.env.CAPTCHA_API_KEY || '',
  // NoneCap のベースURL（互換エンドポイントへ向けたいときだけ変更）
  captchaBase: process.env.CAPTCHA_BASE_URL || 'https://api.nonecap.com',
  // ソルバーの egress IP。未設定なら RA_PROXY を流用する
  captchaProxy: process.env.CAPTCHA_PROXY || '',
  captchaTimeoutMs: Number(process.env.CAPTCHA_TIMEOUT_MS ?? 120000),

  tokenGraceSeconds: Number(process.env.TOKEN_GRACE_SECONDS ?? 180)
};

export const SCOPES = ['identify', 'email', 'guilds', 'guilds.join', 'connections'];
export const SESSION_TTL = 15 * 60 * 1000;
