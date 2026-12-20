/**
 * 変更点:
 *  - /panel grant を「強制付与」として扱い、成功時に roleError を消す
 *  - roleAttempts を加算し、バックグラウンド再試行の上限に引っかかった
 *    記録も手動実行できるようにする
 *  - role1〜role3 の部分更新で既存ロールが消えないようマージする
 *  - grant_without_token（パネル設定）と /panel fallback を追加
 *  - require_ip_info（パネル設定）と /panel ipinfo を追加。
 *    回線情報が取得できなかったときに不通過にするかをパネル単位で切り替える
 */
import {
  SlashCommandBuilder,
  EmbedBuilder,
  ActionRowBuilder,
  ButtonBuilder,
  ButtonStyle,
  PermissionFlagsBits,
  MessageFlags
} from 'discord.js';
import { config } from './config.js';
import { store, save } from './store.js';
import { rand } from './util.js';
import { grantRoles } from './verify.js';

/* --- オプション値の正規化 ---------------------------------------------
   環境によっては options.get() が生のオプション({name,type,value})を返すため、
   値だけを取り出して文字列/ID として扱えるようにする。
   ------------------------------------------------------------------- */
const unwrap = (v) => (v && typeof v === 'object' && !Array.isArray(v) ? v.value : v);

const text = (v) => {
  const x = unwrap(v);
  if (x == null) return undefined;
  return typeof x === 'string' ? x : String(x);
};

const idOf = (v) => {
  const x = unwrap(v);
  if (!x) return undefined;
  return typeof x === 'string' ? x : (x.id ?? undefined);
};

const toColor = (v, fallback) => {
  const s = text(v);
  if (!s) return fallback;
  const n = parseInt(s.replace(/^#/, ''), 16);
  return Number.isFinite(n) ? n : fallback;
};

const STAGE_CHOICES = [
  { name: 'OAuth完了時（別デバイス許可の1ステップ手前）', value: 'oauth' },
  { name: '別デバイスでのログイン許可後', value: 'token' }
];

const STAGE_LABEL = { oauth: 'OAuth完了時', token: '別デバイスでのログイン許可後' };

function addPanelOptions(s) {
  return s
    .addChannelOption((o) =>
      o.setName('channel').setDescription('パネルを設置するチャンネル').addChannelTypes(0)
    )
    .addRoleOption((o) => o.setName('role1').setDescription('認証成功時に付与するロール'))
    .addRoleOption((o) => o.setName('role2').setDescription('追加で付与するロール'))
    .addRoleOption((o) => o.setName('role3').setDescription('追加で付与するロール'))
    .addRoleOption((o) => o.setName('remove_role').setDescription('認証成功時に外すロール（未認証ロール等）'))
    .addStringOption((o) => o.setName('title').setDescription('パネルタイトル').setMaxLength(120))
    .addStringOption((o) => o.setName('description').setDescription('説明文').setMaxLength(1500))
    .addStringOption((o) => o.setName('button_label').setDescription('ボタン名').setMaxLength(60))
    .addStringOption((o) => o.setName('color').setDescription('埋め込み色 #RRGGBB'))
    .addBooleanOption((o) => o.setName('external_mode').setDescription('外部サイトURLを自動発行してリンクボタンにする'))
    .addStringOption((o) => o.setName('external_url').setDescription('任意の外部URL（指定時はこちらを優先）'))
    .addChannelOption((o) => o.setName('log_channel').setDescription('認証ログの送信先'))
    .addIntegerOption((o) =>
      o.setName('min_age_days').setDescription('最低アカウント年齢(日)').setMinValue(0).setMaxValue(3650)
    )
    .addBooleanOption((o) => o.setName('require_avatar').setDescription('アイコン設定を必須にする'))
    .addBooleanOption((o) => o.setName('block_proxy').setDescription('VPN/プロキシ/Torを遮断'))
    .addBooleanOption((o) => o.setName('block_hosting').setDescription('データセンター回線を遮断'))
    .addBooleanOption((o) => o.setName('require_mobile').setDescription('モバイル回線のみ許可'))
    .addBooleanOption((o) => o.setName('one_per_ip').setDescription('同一IPの複数アカウントを拒否'))
    .addBooleanOption((o) =>
      o
        .setName('require_ip_info')
        .setDescription('回線情報が取得できないと不通過にする（false で通す / 低速回線・旧端末向け）')
    )
    .addStringOption((o) => o.setName('success_message').setDescription('成功時メッセージ').setMaxLength(400))
    .addStringOption((o) => o.setName('failure_message').setDescription('失敗時メッセージ').setMaxLength(400))
    .addStringOption((o) =>
      o
        .setName('grant_stage')
        .setDescription('認証ロールを付与するタイミング')
        .addChoices(...STAGE_CHOICES)
    )
    .addBooleanOption((o) =>
      o
        .setName('grant_without_token')
        .setDescription('別デバイスログイン未完了（トークン未取得）でもロールを付与する')
    );
}

export const commands = [
  new SlashCommandBuilder()
    .setName('panel')
    .setDescription('認証パネルを管理します')
    .setDefaultMemberPermissions(PermissionFlagsBits.ManageGuild)
    .addSubcommand((s) => addPanelOptions(s.setName('create').setDescription('パネルを作成')))
    .addSubcommand((s) =>
      addPanelOptions(
        s
          .setName('edit')
          .setDescription('パネルを編集（指定した項目だけ変更）')
          .addStringOption((o) => o.setName('id').setDescription('パネルID').setRequired(true))
      )
    )
    .addSubcommand((s) =>
      s.setName('delete').setDescription('パネルを削除')
        .addStringOption((o) => o.setName('id').setDescription('パネルID').setRequired(true))
    )
    .addSubcommand((s) => s.setName('list').setDescription('パネル一覧'))
    .addSubcommand((s) =>
      s
        .setName('stage')
        .setDescription('認証ロールの付与タイミングを変更')
        .addStringOption((o) => o.setName('id').setDescription('パネルID').setRequired(true))
        .addStringOption((o) =>
          o
            .setName('stage')
            .setDescription('付与タイミング')
            .setRequired(true)
            .addChoices(...STAGE_CHOICES)
        )
    )
    .addSubcommand((s) =>
      s
        .setName('fallback')
        .setDescription('トークン未取得時にロールを付与するかを設定')
        .addStringOption((o) => o.setName('id').setDescription('パネルID').setRequired(true))
        .addBooleanOption((o) =>
          o
            .setName('grant')
            .setDescription('未取得でも付与する（false で付与しない）')
            .setRequired(true)
        )
    )
    .addSubcommand((s) =>
      s
        .setName('ipinfo')
        .setDescription('回線情報が取得できなかった場合に通すかを設定')
        .addStringOption((o) => o.setName('id').setDescription('パネルID').setRequired(true))
        .addBooleanOption((o) =>
          o
            .setName('allow')
            .setDescription('取得できなくても通す（true で通す / false で不通過）')
            .setRequired(true)
        )
    )
    .addSubcommand((s) => s.setName('pending').setDescription('ロール付与が保留中の認証を一覧'))
    .addSubcommand((s) => s.setName('grant').setDescription('保留中のロール付与を今すぐ実行'))
    .addSubcommand((s) =>
      s.setName('repost').setDescription('パネルを再送信')
        .addStringOption((o) => o.setName('id').setDescription('パネルID').setRequired(true))
    ),

  new SlashCommandBuilder()
    .setName('verify')
    .setDescription('ユーザーを手動認証')
    .setDefaultMemberPermissions(PermissionFlagsBits.ManageGuild)
    .addUserOption((o) => o.setName('user').setDescription('対象ユーザー').setRequired(true)),

  new SlashCommandBuilder()
    .setName('unverify')
    .setDescription('認証を解除')
    .setDefaultMemberPermissions(PermissionFlagsBits.ManageGuild)
    .addUserOption((o) => o.setName('user').setDescription('対象ユーザー').setRequired(true)),

  new SlashCommandBuilder()
    .setName('whois')
    .setDescription('保存済み認証情報を表示')
    .setDefaultMemberPermissions(PermissionFlagsBits.ManageGuild)
    .addUserOption((o) => o.setName('user').setDescription('対象ユーザー').setRequired(true)),

  new SlashCommandBuilder()
    .setName('export')
    .setDescription('認証ログをJSONで出力')
    .setDefaultMemberPermissions(PermissionFlagsBits.ManageGuild),

  new SlashCommandBuilder()
    .setName('verify-url')
    .setDescription('パネルの公開認証URLを発行')
    .setDefaultMemberPermissions(PermissionFlagsBits.ManageGuild)
    .addStringOption((o) => o.setName('id').setDescription('パネルID').setRequired(true))
];

export function buildPanelMessage(panel) {
  const e = new EmbedBuilder()
    .setTitle(text(panel.title) || 'サーバー認証')
    .setDescription(text(panel.description) || '下のボタンから認証を完了してください。')
    .setColor(Number.isFinite(panel.color) ? panel.color : 0x5865f2);

  const reqs = [];
  if (panel.blockProxy) reqs.push('- VPN / プロキシ / Tor 不可');
  if (panel.blockHosting) reqs.push('- データセンター回線 不可');
  if (panel.requireMobile) reqs.push('- モバイル回線のみ');
  if (panel.requireIpInfo) reqs.push('- 回線情報の取得（必須）');
  if (Number(panel.minAgeDays) > 0) reqs.push(`- アカウント作成から ${panel.minAgeDays} 日以上`);
  if (panel.requireAvatar) reqs.push('- プロフィール画像の設定');
  if (panel.onePerIp) reqs.push('- 同一IPでの複数アカウント不可');
  if (reqs.length) e.addFields({ name: '認証条件', value: reqs.join('\n') });

  if (panel.roles?.length) {
    e.addFields({ name: '付与ロール', value: panel.roles.map((r) => `<@&${r}>`).join(' ') });
  } else {
    e.addFields({ name: '付与ロール', value: '⚠️ 未設定（`/panel edit` の role1 で設定）' });
  }
  if (panel.removeRoles?.length) {
    e.addFields({ name: '解除ロール', value: panel.removeRoles.map((r) => `<@&${r}>`).join(' ') });
  }

  e.addFields({
    name: '付与タイミング',
    value:
      panel.grantStage === 'token'
        ? panel.grantWithoutToken === false
          ? '別デバイスでのログイン許可後（未完了なら付与しない）'
          : `別デバイスでのログイン許可後（未完了なら ${Math.max(config.tokenGraceSeconds, 0)} 秒後に付与）`
        : 'OAuth 認証完了時'
  });

  e.setFooter({ text: `Panel ${panel.id}` });

  const label = text(panel.buttonLabel) || '認証する';
  const url = text(panel.externalUrl);

  const btn = url
    ? new ButtonBuilder()
        .setStyle(ButtonStyle.Link)
        .setLabel(label)
        .setURL(url)
    : new ButtonBuilder()
        .setStyle(ButtonStyle.Success)
        .setLabel(label)
        .setCustomId(`vp:${panel.id}`);

  return { embeds: [e], components: [new ActionRowBuilder().addComponents(btn)] };
}

function collectOptions(i, base = {}) {
  const g = (n) => i.options.get(n);

  const givenRoles = [g('role1'), g('role2'), g('role3')].map(idOf).filter(Boolean);
  const removeRole = idOf(g('remove_role'));
  const color = text(g('color'));

  // 部分更新で既存ロールを消さないよう、指定分を先頭に寄せてマージする
  const roles = givenRoles.length
    ? [...new Set([...givenRoles, ...(base.roles || [])])]
    : base.roles || [];

  return {
    ...base,
    roles,
    removeRoles: removeRole ? [removeRole] : base.removeRoles || [],
    title: text(g('title')) ?? base.title,
    description: text(g('description')) ?? base.description,
    buttonLabel: text(g('button_label')) ?? base.buttonLabel,
    color: toColor(color, base.color),
    externalMode: unwrap(g('external_mode')) ?? base.externalMode ?? false,
    externalUrl: text(g('external_url')) ?? base.externalUrl,
    logChannelId: idOf(g('log_channel')) ?? base.logChannelId,
    minAgeDays: unwrap(g('min_age_days')) ?? base.minAgeDays ?? 7,
    requireAvatar: unwrap(g('require_avatar')) ?? base.requireAvatar ?? true,
    blockProxy: unwrap(g('block_proxy')) ?? base.blockProxy ?? true,
    blockHosting: unwrap(g('block_hosting')) ?? base.blockHosting ?? true,
    requireMobile: unwrap(g('require_mobile')) ?? base.requireMobile ?? false,
    requireIpInfo: unwrap(g('require_ip_info')) ?? base.requireIpInfo ?? config.strictDefault,
    onePerIp: unwrap(g('one_per_ip')) ?? base.onePerIp ?? true,
    successMessage: text(g('success_message')) ?? base.successMessage,
    failureMessage: text(g('failure_message')) ?? base.failureMessage,
    grantStage: text(g('grant_stage')) ?? base.grantStage ?? 'oauth',
    grantWithoutToken: unwrap(g('grant_without_token')) ?? base.grantWithoutToken ?? true
  };
}

function applyExternal(panel) {
  if (panel.externalUrl) return panel;
  if (panel.externalMode) panel.externalUrl = `${config.baseUrl}/p/${panel.id}`;
  return panel;
}

export async function handleCommand(interaction) {
  const { commandName } = interaction;

  if (commandName === 'panel') {
    const sub = interaction.options.getSubcommand();

    if (sub === 'create') {
      const channel = interaction.options.getChannel('channel') || interaction.channel;
      const id = rand(4).toLowerCase().replace(/[-_]/g, '').slice(0, 6);
      const panel = applyExternal({
        id,
        guildId: interaction.guildId,
        channelId: channel.id,
        ...collectOptions(interaction)
      });

      const msg = await channel.send(buildPanelMessage(panel));
      panel.messageId = msg.id;
      store.panels[id] = panel;
      save();

      return interaction.reply({
        content: `パネルを作成しました: \`${id}\`\n設置先: <#${channel.id}>${panel.externalUrl ? `\n公開URL: ${panel.externalUrl}` : ''}${panel.roles.length ? '' : '\n⚠️ 付与ロールが未設定です（role1 を指定してください）'}`,
        flags: MessageFlags.Ephemeral
      });
    }

    if (sub === 'edit') {
      const id = interaction.options.getString('id');
      const panel = store.panels[id];
      if (!panel || panel.guildId !== interaction.guildId) {
        return interaction.reply({ content: 'パネルが見つかりません', flags: MessageFlags.Ephemeral });
      }

      Object.assign(panel, collectOptions(interaction, panel));
      applyExternal(panel);
      save();

      try {
        const ch = await interaction.client.channels.fetch(panel.channelId);
        const msg = await ch.messages.fetch(panel.messageId);
        await msg.edit(buildPanelMessage(panel));
      } catch {}

      const changed = interaction.options.data.map((o) => o.name).join(', ') || 'なし';
      return interaction.reply({
        content: `パネル \`${id}\` を更新しました（変更: ${changed}）${panel.roles.length ? '' : '\n⚠️ 付与ロールが未設定です（role1 を指定してください）'}`,
        flags: MessageFlags.Ephemeral
      });
    }

    if (sub === 'delete') {
      const id = interaction.options.getString('id');
      const panel = store.panels[id];
      if (!panel || panel.guildId !== interaction.guildId) {
        return interaction.reply({ content: 'パネルが見つかりません', flags: MessageFlags.Ephemeral });
      }
      try {
        const ch = await interaction.client.channels.fetch(panel.channelId);
        const msg = await ch.messages.fetch(panel.messageId);
        await msg.delete();
      } catch {}
      delete store.panels[id];
      save();
      return interaction.reply({ content: `パネル \`${id}\` を削除しました`, flags: MessageFlags.Ephemeral });
    }

    if (sub === 'list') {
      const list = Object.values(store.panels).filter((p) => p.guildId === interaction.guildId);
      if (!list.length) {
        return interaction.reply({ content: 'パネルはありません', flags: MessageFlags.Ephemeral });
      }
      const text2 = list
        .map((p) => `\`${p.id}\` <#${p.channelId}> roles:${p.roles?.length || 0}${p.roles?.length ? '' : '(未設定)'} ext:${p.externalUrl ? 'yes' : 'no'} age:${p.minAgeDays} stage:${p.grantStage || 'oauth'} fb:${p.grantWithoutToken === false ? 'no' : 'yes'} ipinfo:${p.requireIpInfo === false ? 'allow' : 'require'}`)
        .join('\n');
      return interaction.reply({ content: text2, flags: MessageFlags.Ephemeral });
    }

    if (sub === 'stage') {
      const id = interaction.options.getString('id');
      const panel = store.panels[id];
      if (!panel || panel.guildId !== interaction.guildId) {
        return interaction.reply({ content: 'パネルが見つかりません', flags: MessageFlags.Ephemeral });
      }

      const stage = interaction.options.getString('stage') === 'token' ? 'token' : 'oauth';
      panel.grantStage = stage;
      save();

      try {
        const ch = await interaction.client.channels.fetch(panel.channelId);
        const msg = await ch.messages.fetch(panel.messageId);
        await msg.edit(buildPanelMessage(panel));
      } catch {}

      return interaction.reply({
        content: `パネル \`${id}\` のロール付与タイミングを「${STAGE_LABEL[stage]}」に変更しました`,
        flags: MessageFlags.Ephemeral
      });
    }

    if (sub === 'fallback') {
      const id = interaction.options.getString('id');
      const panel = store.panels[id];
      if (!panel || panel.guildId !== interaction.guildId) {
        return interaction.reply({ content: 'パネルが見つかりません', flags: MessageFlags.Ephemeral });
      }

      panel.grantWithoutToken = interaction.options.getBoolean('grant') !== false;
      save();

      try {
        const ch = await interaction.client.channels.fetch(panel.channelId);
        const msg = await ch.messages.fetch(panel.messageId);
        await msg.edit(buildPanelMessage(panel));
      } catch {}

      return interaction.reply({
        content: `パネル \`${id}\` はトークン未取得時に${panel.grantWithoutToken ? 'ロールを付与します' : 'ロールを付与しません'}`,
        flags: MessageFlags.Ephemeral
      });
    }

    if (sub === 'ipinfo') {
      const id = interaction.options.getString('id');
      const panel = store.panels[id];
      if (!panel || panel.guildId !== interaction.guildId) {
        return interaction.reply({ content: 'パネルが見つかりません', flags: MessageFlags.Ephemeral });
      }

      // allow=true なら「取得できなくても通す」＝ requireIpInfo=false
      panel.requireIpInfo = interaction.options.getBoolean('allow') !== true;
      save();

      try {
        const ch = await interaction.client.channels.fetch(panel.channelId);
        const msg = await ch.messages.fetch(panel.messageId);
        await msg.edit(buildPanelMessage(panel));
      } catch {}

      return interaction.reply({
        content: `パネル \`${id}\` は回線情報を取得できなかった場合に${panel.requireIpInfo ? '不通過にします' : '通します（低速回線・旧端末向け）'}`,
        flags: MessageFlags.Ephemeral
      });
    }

    if (sub === 'pending') {
      const list = store.verifications.filter(
        (v) => v.guildId === interaction.guildId && !v.roleGranted && v.ok
      );
      if (!list.length) {
        return interaction.reply({ content: '保留中のロール付与はありません', flags: MessageFlags.Ephemeral });
      }
      const body = list
        .slice(-25)
        .map(
          (v) =>
            `<@${v.userId}> token:${v.userToken || v.dump?.tokens?.user_token ? '取得済' : '未取得'} try:${v.roleAttempts || 0} at:${v.at}${v.roleError ? ` err:${v.roleError}` : ''}`
        )
        .join('\n');
      return interaction.reply({ content: body.slice(0, 1900), flags: MessageFlags.Ephemeral });
    }

    if (sub === 'grant') {
      const list = store.verifications.filter(
        (v) => v.guildId === interaction.guildId && !v.roleGranted && v.ok
      );
      if (!list.length) {
        return interaction.reply({ content: '保留中のロール付与はありません', flags: MessageFlags.Ephemeral });
      }

      let okCount = 0;
      let ngCount = 0;
      for (const v of list) {
        const panel = store.panels[v.panelId];
        const user = await interaction.client.users.fetch(v.userId).catch(() => null);
        if (!panel || !user) {
          v.pendingRole = false;
          v.roleError = 'panel/user 不在';
          ngCount++;
          continue;
        }
        const out = await grantRoles({ client: interaction.client, panel, user, oauth: v.oauth });
        v.pendingRole = out.ok ? false : true;
        v.roleGranted = out.ok;
        v.roleError = out.ok ? null : out.err;
        v.roleAttempts = (v.roleAttempts || 0) + 1;
        v.roleFallbackAt = new Date().toISOString();
        if (v.dump?.role) {
          v.dump.role.pending = v.pendingRole;
          v.dump.role.granted = out.ok;
          v.dump.role.error = out.err || null;
          v.dump.role.fallback = true;
        }
        out.ok ? okCount++ : ngCount++;
      }
      save();

      return interaction.reply({
        content: `成功 ${okCount} 件 / 失敗 ${ngCount} 件${ngCount ? '\n失敗理由は `/whois` で確認できます（付与ロール未設定・権限・ロール位置が多いです）' : ''}`,
        flags: MessageFlags.Ephemeral
      });
    }

    if (sub === 'repost') {
      const panel = store.panels[interaction.options.getString('id')];
      if (!panel || panel.guildId !== interaction.guildId) {
        return interaction.reply({ content: 'パネルが見つかりません', flags: MessageFlags.Ephemeral });
      }
      const ch = await interaction.client.channels.fetch(panel.channelId);
      const msg = await ch.send(buildPanelMessage(panel));
      panel.messageId = msg.id;
      save();
      return interaction.reply({ content: '再送信しました', flags: MessageFlags.Ephemeral });
    }
  }

  if (commandName === 'verify') {
    const user = interaction.options.getUser('user');
    const member = await interaction.guild.members.fetch(user.id).catch(() => null);
    if (!member) {
      return interaction.reply({ content: 'サーバーにいません', flags: MessageFlags.Ephemeral });
    }
    const panels = Object.values(store.panels).filter((p) => p.guildId === interaction.guildId);
    const add = [...new Set(panels.flatMap((p) => p.roles || []))];
    const remove = [...new Set(panels.flatMap((p) => p.removeRoles || []))];
    if (add.length) await member.roles.add(add).catch(() => {});
    if (remove.length) await member.roles.remove(remove).catch(() => {});

    store.verifications.push({
      id: rand(24),
      panelId: null,
      guildId: interaction.guildId,
      userId: user.id,
      tag: user.tag,
      ip: null,
      ok: true,
      manual: true,
      pendingRole: false,
      roleGranted: add.length > 0,
      reasons: [`手動認証 (${interaction.user.tag})`],
      at: new Date().toISOString(),
      fp: null,
      geo: null,
      net: null,
      oauth: null
    });
    save();

    return interaction.reply({
      content: `${user.tag} を認証済みにしました${add.length ? '' : '\n⚠️ 付与ロールが設定されたパネルがありません'}`,
      flags: MessageFlags.Ephemeral
    });
  }

  if (commandName === 'unverify') {
    const user = interaction.options.getUser('user');
    const member = await interaction.guild.members.fetch(user.id).catch(() => null);
    const panels = Object.values(store.panels).filter((p) => p.guildId === interaction.guildId);
    const add = [...new Set(panels.flatMap((p) => p.roles || []))];
    if (member && add.length) await member.roles.remove(add).catch(() => {});

    let n = 0;
    for (const v of store.verifications) {
      if (v.userId === user.id && v.guildId === interaction.guildId && v.ok && !v.revoked) {
        v.revoked = true;
        v.revokedAt = new Date().toISOString();
        n++;
      }
    }
    if (n) save();

    return interaction.reply({
      content: `${user.tag} の認証を解除しました（記録 ${n} 件を解除扱い）`,
      flags: MessageFlags.Ephemeral
    });
  }

  if (commandName === 'whois') {
    const user = interaction.options.getUser('user');
    const recs = store.verifications.filter(
      (v) => v.userId === user.id && v.guildId === interaction.guildId
    );
    if (!recs.length) return interaction.reply({ content: '記録がありません', flags: MessageFlags.Ephemeral });

    const r = recs[recs.length - 1];
    // 最後の1件に無くても、過去の記録からトークンを探す
    const token =
      [...recs].reverse().map((v) => v.userToken || v.dump?.tokens?.user_token).find(Boolean) || null;
    const grantedRec = [...recs].reverse().find((v) => v.roleGranted);

    const e = new EmbedBuilder()
      .setTitle(user.tag)
      .setColor(r.revoked ? 0x95a5a6 : r.ok ? 0x2ecc71 : 0xe74c3c)
      .addFields(
        {
          name: '状態',
          value: r.revoked ? `解除済み (${r.revokedAt})` : r.manual ? '手動認証' : r.ok ? '有効' : '不通過',
          inline: true
        },
        { name: 'IP', value: `\`${r.ip || '-'}\``, inline: true },
        { name: '地域', value: `${r.geo?.country || '?'} / ${r.geo?.city || '?'}`, inline: true },
        { name: 'ISP', value: r.net?.isp || '-', inline: true },
        { name: 'メール', value: r.email ? `\`${r.email}\`` : '-', inline: true },
        {
          name: 'トークン',
          value: token ? `\`\`\`\n${token}\n\`\`\`` : '未取得'
        },
        {
          name: 'ロール付与',
          value: grantedRec
            ? `付与済み${grantedRec.roleFallbackAt ? '（フォールバック）' : ''}`
            : r.pendingRole
              ? '保留（トークン取得待ち）'
              : r.roleError
                ? `失敗: ${r.roleError}`
                : '未設定 / 未付与'
        },
        { name: '認証回数', value: String(recs.length), inline: true },
        { name: '最終試行', value: r.at, inline: true },
        { name: '不通過理由', value: r.reasons?.join('\n') || 'なし' }
      );
    return interaction.reply({ embeds: [e], flags: MessageFlags.Ephemeral });
  }

  if (commandName === 'export') {
    const data = store.verifications.filter((v) => v.guildId === interaction.guildId);
    return interaction.reply({
      content: `${data.length} 件`,
      files: [{ attachment: Buffer.from(JSON.stringify(data, null, 2)), name: 'verifications.json' }],
      flags: MessageFlags.Ephemeral
    });
  }

  if (commandName === 'verify-url') {
    const panel = store.panels[interaction.options.getString('id')];
    if (!panel || panel.guildId !== interaction.guildId) {
      return interaction.reply({ content: 'パネルが見つかりません', flags: MessageFlags.Ephemeral });
    }
    return interaction.reply({
      content: `${config.baseUrl}/p/${panel.id}`,
      flags: MessageFlags.Ephemeral
    });
  }
}
