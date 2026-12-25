/**
 * 外向き到達性の切り分け用。プロキシを張る前後で実行して差分を見る。
 *   node scripts/netcheck.js
 *   NET_EGRESS_PROXY=http://user:pass@host:port node scripts/netcheck.js
 * exit 0 = 主要ターゲット到達可 / exit 1 = 経路が死んでいる
 */
import dns from 'node:dns/promises';
import { probe, egressProxyActive } from '../src/net.js';

const TARGETS = [
  ['discord', 'https://discord.com/api/v10/gateway'],
  ['nonecap', 'https://api.nonecap.com/v1/me'],
  ['ip-api', 'http://ip-api.com/json/1.1.1.1?fields=status,country,isp'],
  ['ipwho', 'https://ipwho.is/1.1.1.1'],
  ['ipapi.co', 'https://ipapi.co/1.1.1.1/json/'],
  ['ipinfo', 'https://ipinfo.io/1.1.1.1/json'],
  ['raw-ip', 'http://1.1.1.1/'],
  ['google', 'https://www.google.com/']
];

const HOSTS = ['api.nonecap.com', 'ip-api.com', 'ipwho.is', 'discord.com'];

console.log(`node ${process.version} / egress proxy: ${egressProxyActive ? 'ON' : 'OFF'}`);

for (const h of HOSTS) {
  try {
    const [v4, v6] = await Promise.all([
      dns.resolve4(h).catch(() => []),
      dns.resolve6(h).catch(() => [])
    ]);
    console.log(`dns ${h} A=${v4.join(',') || '-'} AAAA=${v6.join(',') || '-'}`);
  } catch (e) {
    console.log(`dns ${h} NG ${e.code || e.name}`);
  }
}

const rows = await Promise.all(
  TARGETS.map(async ([label, url]) => ({ label, ...(await probe(url, { ms: 10000 })) }))
);

for (const r of rows) {
  console.log(
    `${r.ok ? 'ok ' : 'NG '} ${String(r.status || r.error).padEnd(14)} ${r.label.padEnd(10)} ${r.ms}ms`
  );
}

const by = (l) => rows.find((r) => r.label === l);
const ipOk = ['ip-api', 'ipwho', 'ipapi.co', 'ipinfo'].filter((l) => by(l)?.ok).length;
const fail = [];
if (!by('nonecap')?.ok) fail.push('nonecap');
if (ipOk === 0) fail.push('ip-lookup(all)');

if (fail.length) {
  console.log(`\n判定: NG (${fail.join(', ')}) → 経路が塞がれています。NET_EGRESS_PROXY を設定してください`);
  process.exit(1);
}
console.log('\n判定: OK');
