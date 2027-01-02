// SPDX-License-Identifier: MIT
// Lightweight client-side i18n (EN / zh-CN) for the OveredLink web portal.
// Keeps original English text intact in index.html and updates text/attrs via
// textContent and setAttribute (no innerHTML, strictly CSP-safe).
(function () {
  'use strict';

  const STORAGE_KEY = 'overedlink_lang';
  const origText = new WeakMap();
  const origAttrs = new WeakMap();
  let origTitle = null;
  let origDesc = null;

  // Synchronous locale registry (split into web/i18n/<locale>.js under //go:embed if more locales are added).
  const LOCALES = Object.create(null);
  const SIMPLIFIED_ZH_RE = /^(?:zh|zh[-_](?:cn|sg|hans)(?:[-_].*)?)$/i;

  LOCALES['zh-CN'] = {
    ui: {
    'meta.pageTitle': 'OVERED.LINK // 装甲核心 V 与裁决日联机网络',
    'meta.pageDesc': 'OVERED.LINK — 装甲核心 V 与装甲核心：裁决日专属联机网络。支持 OveredV 与 RPCS3 跨平台联机、持久化世界模式以及免账号独立对战大厅。',

    // Header & banners
    'header.aria': 'OveredLink 网络顶栏',
    'header.sub': '装甲核心 V 与裁决日',
    'header.interopTag': 'OVEREDV × RPCS3 × 开放客户端',
    'motd.aria': '服务器公告',
    'motd.details': '查看详情',
    'motd.dismiss': '关闭',
    'motd.level.info': '公告',
    'motd.level.event': '活动',
    'motd.level.warn': '提醒',
    'motd.level.maint': '维护',
    'invite.aria': '好友邀请',
    'invite.prefix': '好友链接：',
    'invite.addFriend': '添加好友',
    'invite.dismiss': '忽略',
    'invite.team': '{game} 小队：{team}',
    'invite.onlineNow': '当前在线',
    'invite.overedPilot': 'OVERED 驾驶员',
    'invite.disabled': '门户已禁用',
    'invite.self': '这是你的好友链接',
    'invite.addPilot': '添加 {pilot}',
    'invite.signInToAdd': '登录后添加',
    'invite.sending': '发送中...',

    // Main console tabs
    'console.aria': 'OveredLink 控制台',
    'ltabs.aria': '网络视图',
    'ltab.pilots': '驾驶员',
    'ltab.world': '世界战争',
    'ltab.lobbies': '大厅与排行榜',
    'ltab.openCount': '{n} 个开放',

    // Map pane
    'map.layers.aria': '地图图层开关',
    'map.layer.pilots': '驾驶员',
    'map.layer.fronts': 'ACVD 前线',
    'map.layer.bosses': 'Boss',
    'map.layer.city': 'ACV 都市',
    'map.status.connecting': '连接中...',
    'map.status.syncing': '同步中',
    'map.status.stale': '地图已过期',
    'map.status.offline': '地图离线',
    'map.status.last': '上次 {time}',
    'map.status.online': '{n} 人在线',
    'map.canvas.aria': '驾驶员分布、ACVD 裁决战争前线与 ACV 都市战区地图。点击标记查看详情。',
    'map.hint': '点击标记查看详情',
    'map.inset.title': '都市 // ACV',
    'map.cityDrawer.title': '都市 // ACV 征服战',
    'map.blocksCount': '{claimed}/{total} 区块',
    'map.legend.overed': 'Overed 账号',
    'map.legend.independent': '独立模式',
    'map.legend.boss': 'Boss',
    'map.legend.sirius': '天狼星',
    'map.legend.venide': '威尼德',
    'map.legend.evergreen': '常青',
    'map.tt.close': '关闭情报卡',
    'map.tt.vdCode': '{code} · ACVD 裁决战争',
    'map.tt.acvCode': '{code} · 都市 (ACV)',
    'map.tt.frontFallback': '前线 {id}',
    'map.tt.sectorFallback': '战区 {id}',
    'map.tt.frontStatus': '前线状态',
    'map.tt.unavailable': '不可用',
    'map.tt.faction': '所属阵营',
    'map.tt.frontPower': '前线战力',
    'map.tt.frontBase': '前线基地',
    'map.tt.baseAp': '基地耐久',
    'map.tt.season': '赛季',
    'map.tt.regVer': ' · 规则 v{ver}',
    'map.tt.noData': '无数据',
    'map.tt.contested': '争夺中',
    'map.tt.claimed': '已占领',
    'map.tt.open': '空闲',
    'map.tt.claimedBlocks': '已占领区块',
    'map.tt.leadingTeam': '领先小队',
    'map.tt.noLeader': '暂无领先',
    'map.tt.unclaimed': '未被占领',
    'map.tt.held': '已占',
    'map.tt.free': '空闲',
    'map.tt.lastKnown': '最后已知位置',
    'map.tt.pilotLoc': '驾驶员位置',
    'map.tt.pilotsBadge': '{n} 名驾驶员',
    'map.tt.regionUnknown': '未知地区',
    'map.tt.viewWar': '查看 {game} 世界战争 →',
    'map.tt.pinHint': '点击固定 · 在世界战争中查看',

    // World War pane
    'war.group.aria': '选择世界战争游戏',
    'war.tab.acvSub': '都市 · 征服战',
    'war.tab.acvdSub': '裁决战争',
    'war.guide.acv': '装甲核心 V · 小队争夺都市 8 大战区内的 24 个区块，进度条显示各区块耐久度。',
    'war.guide.acvd': '装甲核心：裁决日 · 三大阵营争夺 7 条前线，进度条显示前线战力（满分 2,000）。',
    'war.pill.season': '赛季',
    'war.pill.seasonChecking': '查询中...',
    'war.pill.claimedBlocks': '已占领区块',
    'war.pill.frontsHeld': '阵营前线',
    'war.pill.bosses': '当前 Boss',
    'war.box.seasonStatus': '赛季状态',
    'war.box.seasonChecking': '正在查询世界模式...',
    'war.box.bossRotation': 'Boss 轮换',
    'war.box.bossChecking': '正在查询日程...',
    'war.box.topTeams': '头部小队',
    'war.box.topTeamsChecking': '正在查询名单...',
    'war.box.topPilots': '世界模式驾驶员排名',
    'war.box.topPilotsChecking': '正在查询驾驶员...',
    'war.box.seasonArchives': '60 天赛季历史档案',
    'war.box.archivesChecking': '正在查询赛季档案...',
    'war.teams.acv': 'ACV 小队 · 区块',
    'war.teams.acvd': 'ACVD 小队 · 积分',
    'war.pilots.acv': 'ACV 驾驶员 · 佣兵出击与成长零件',
    'war.pilots.acvd': 'ACVD 驾驶员 · 赛季积分与胜场',
    'war.loading': '正在加载…',
    'war.loadingTerr': '正在加载战区…',
    'war.disabled': '已禁用',
    'war.unavailable': '不可用',
    'war.worldDisabled': '{game} 世界模式未在此服务器启用。',
    'war.terrUnavailable': '{game} 战区数据不可用。',
    'war.vdPower': '战力 {pwr}',
    'war.vdPipTitle': '{name}：{faction}（战力 {pwr}/2000）',
    'war.vdScheduleNote': '特殊出击 · 共 {n} 只 Boss 轮换{reg}',
    'war.vdRegVer': ' · 规则 v{ver}',
    'war.vdScheduleUnavailable': '裁决战争日程不可用。',
    'war.factionCounts': '天狼星 {s} · 威尼德 {v} · 常青 {e}',
    'war.acvBlocksSummary': '{claimed} / {total} 区块',
    'war.acvBlocksContested': '{claimed} / {total}（{contested} 争夺中）',
    'war.noClearLeader': '暂无明确领先',
    'war.unclaimedSector': '无人占领战区',
    'war.blockFallback': '区块 #{id}',
    'war.blockPipTitle': '{name}：{owner}（耐久 {pct}%{contested}）',
    'war.blockContestedTag': '，争夺中',
    'war.sectorContested': ' · 争夺中',
    'war.headlineDefault': '征服战',
    'war.noBattles': '本赛季尚无战区战斗记录。请通过 OveredV 或 RPCS3 进入世界模式争夺区块。',
    'war.seasonName': '第 {n} 赛季',
    'war.finale': '决赛周',
    'war.resetsAt': ' · 重置时间 {ts}',
    'war.finaleAllBosses': '赛季决赛周 · 全部 {n} 只世界 Boss 已激活',
    'war.finalePaused': '赛季决赛周 · 游戏内 Boss 任务已暂停',
    'war.worldStats': '{pilots} 名注册驾驶员 · {teams} 支小队 · {merc} 名佣兵 · {sess} 个会话',
    'war.prevWinner': '上赛季冠军（{season}）：{team}',
    'war.none': '无',
    'war.bossPaused': '已暂停',
    'war.bossFinaleAll': '决赛周 — 全部 {n} 只 Boss',
    'war.bossWeekendSurge': '周末狂潮（{n} 只）',
    'war.bossActiveCount': '{n} 只进行中',
    'war.bossPausedNote': 'Boss 任务已暂停，下方显示预排日程。',
    'war.bossHdrPaused': '已暂停 · 预排 {n} 只',
    'war.bossHdrFinale': '决赛周 · 全部 {n} 只激活',
    'war.bossHdrSurge': '周末狂潮 · 全部 {n} 只',
    'war.bossHdrMulti': '{n} 只 Boss 进行中',
    'war.tagLive': '进行中',
    'war.tagPaused': '已暂停',
    'war.nextMon': '下周一 · ',
    'war.next': '下一场 · ',
    'war.startsIn': '{time}后开始',
    'war.weeklySurgeHint': '周一至周五精选 Boss · 周六至周日 00:00Z 解锁全部 {n} 只',
    'war.weeklyHint': '周一至周五精选 Boss · 每周轮换',
    'war.noBosses': '暂无已排期的 Boss。',
    'war.noTeams': '暂无小队排名。',
    'war.noPilots': '尚无已注册的世界模式驾驶员。',
    'war.teamScoreAcvd': '{pts} 积分 · {wins} 胜',
    'war.teamScoreAcv': '{blocks} 区块 · {wins} 胜',
    'war.pilotMetaAcv': '{sorties} 佣兵 · {grown}/{parts} 成长',
    'war.pilotMetaAcvd': '{score} 分 · {wins}胜 · {boss} Boss',
    'war.graceTag': '休战奖励期',
    'war.graceAllBosses': '赛后 24 小时奖励期 · 全部 {n} 场特殊出击已解锁',
    'war.bossGraceAll': '奖励期 — 全部 {n} 只 Boss',
    'war.bossHdrGrace': '赛后奖励期 · 全部 {n} 只激活',
    'war.bossRosterSummary': '查看完整轮换名单（共 {n} 只）',
    'war.archiveEmpty': '暂无已完结赛季档案。{season} 将于 {ts} 结算（{days} 天周期）。',
    'war.archiveWinnerTeam': '冠军小队：{team}',
    'war.archiveWinnerFaction': '获胜阵营：{faction}',
    'war.archiveMetaAcv': '{claimed}/{total} 区块 · {teams} 支小队 · {pilots} 名驾驶员 · {battles} 场战斗',
    'war.archiveMetaAcvd': '天狼星 {s} · 威尼德 {v} · 常青 {e} · 榜首小队：{team}',
    'war.archiveStandingsToggle': '归档小队与驾驶员榜单（{teams} / {pilots}）',
    'war.subtabs.aria': '世界战争子视图',
    'war.subtab.fronts': '战线与领地',
    'war.subtab.bosses': 'Boss 轮换',
    'war.subtab.standings': '排行榜与赛季档案',

    // Lobbies & Leaderboards pane
    'lobbies.hd': '独立对战大厅',
    'lobbies.desc': '在 OveredV 中免账号直接加入自由对战。Overed 跨平台房间仅在游戏内显示。',
    'lobbies.filter.aria': '筛选独立对战大厅',
    'lobbies.filter.all': '全部',
    'lobbies.loading': '正在加载大厅…',
    'lobbies.unavailable': '大厅列表不可用，正在自动重试。',
    'lobbies.opsMeta': '{open} 开放 · {match} 对战中',
    'lobbies.unknownGame': '未知游戏',
    'lobbies.roomTitle': '{game} · 房间 #{id}',
    'lobbies.roomMeta': '房主 {owner} · {players}/{max} 人',
    'lobbies.tagMatch': '对战中',
    'lobbies.tagFull': '已满',
    'lobbies.tagOpen': '开放',
    'lobbies.emptyAll': '当前没有独立对战房间。',
    'lobbies.emptyGame': '当前没有 {game} 独立对战房间。',
    'lb.hd': '排行榜',
    'lb.source.overed': 'Overed · RPCN',
    'lb.source.local': '本地服务器',
    'lb.desc': '按游戏展示驾驶员分数。世界模式小队排名请前往“世界战争”查看。',
    'lb.jumpWorld': '查看世界战争驾驶员、小队与 60 天赛季档案 →',
    'lb.game.aria': '选择排行榜游戏',
    'lb.vdBoards.aria': '选择 ACVD 排行榜',
    'lb.vdHardcore': '硬核模式',
    'lb.vdAc5Total': 'AC5 总分',
    'lb.scoreHeadLeft': '排名 / 驾驶员',
    'lb.scoreHeadRight': '分数 ↓',
    'lb.loading': '正在加载排名...',
    'lb.loadingScores': '正在加载分数…',
    'lb.label.acvd2': 'ACVD · 硬核模式',
    'lb.label.acvd1': 'ACVD · AC5 总分',
    'lb.label.acv1': 'ACV · 驾驶员分数',
    'lb.boardSuffix': '',
    'lb.worldTopPreviewHd': '世界模式活跃驾驶员前 5',
    'lb.loadFailed': '无法加载分数，正在自动重试。',
    'lb.disabled': '本服务器已禁用排行榜。独立对战大厅不计排位。',
    'lb.empty': '{label} 暂无分数记录。',

    // Right panel tabs
    'rtabs.aria': '驾驶员与连接指南',
    'rtab.pilot': '驾驶员',
    'rtab.connect': '如何连接',
    'rtab.download': '下载',

    // Auth / Pilot card
    'auth.checking': '正在检查 Overed 账号…',
    'auth.offline': '本服务器已关闭账号功能。请在 OveredV 中选择“独立模式”加入自由对战。',
    'auth.callsign': '呼号',
    'auth.password': '密码',
    'auth.code': '验证码',
    'auth.email': '邮箱',
    'auth.newPass': '新密码',
    'auth.show': '显示',
    'auth.hide': '隐藏',
    'auth.showAria': '显示密码',
    'auth.hideAria': '隐藏密码',
    'auth.emailCodePh': '邮件验证码',
    'auth.resend': '重发',
    'auth.resending': '发送中...',
    'auth.signIn': '登录',
    'auth.signingIn': '登录中...',
    'auth.register': '注册',
    'auth.recover': '找回账号',
    'auth.firstTimeCode': '首次登录验证码？',
    'auth.enterEmailCode': '输入邮件验证码',
    'auth.hideEmailCode': '隐藏邮件验证码',
    'auth.createTitle': '创建 OVERED 账号',
    'auth.backSignIn': '← 返回登录',
    'auth.passHintPh': '至少 6 位字符',
    'auth.registerHint': '请使用 3–16 位字母、数字、下划线或连字符，且以字母开头。我们会向你的邮箱发送激活 ACV 与 ACVD 账号所需的验证码。',
    'auth.createBtn': '创建账号',
    'auth.creating': '创建中...',
    'auth.recoverTitle': '找回账号',
    'auth.step1': '第 1 步 · 发送重置验证码',
    'auth.sendReset': '发送重置验证码',
    'auth.sending': '发送中...',
    'auth.step2': '第 2 步 · 设置新密码',
    'auth.codeFromEmailPh': '邮件收到的验证码',
    'auth.newPassPh': '输入新密码',
    'auth.setNewPass': '设置新密码',
    'auth.updating': '更新中...',
    'auth.sessionCheckFailed': '会话检查失败，你仍可直接尝试登录。',
    'auth.needCredsFirst': '请先填写呼号和密码。',
    'auth.codeResent': '验证邮件已重新发送。',
    'auth.acctCreated': '账号已创建，请输入邮箱收到的验证码。',
    'auth.resetSent': '如果账号信息匹配，重置验证码已发送至邮箱。',
    'auth.needCallsignStep1': '请先在第 1 步中填写呼号。',
    'auth.passUpdated': '密码已更新。',
    'auth.signedOut': '已退出登录。',
    'auth.signOutFailed': '退出登录失败：{err}',
    'auth.signOutBeforeReset': '重置密码前退出登录失败：{err}',
    'auth.acctDeleted': '账号已删除。',
    'auth.deleteConfirm': '确定永久删除 OVERED 账号“{user}”？此操作无法撤销。',
    'auth.working': '处理中...',

    // Profile card
    'pf.emblemTag': '驾驶员',
    'pf.expandTitle': '好友与设置',
    'pf.expandAria': '打开好友与设置',
    'pf.acvTeam': 'ACV 小队',
    'pf.acvdTeam': 'ACVD 小队',
    'pf.noTeam': '无小队',
    'pf.checking': '查询中…',
    'pf.unavailable': '不可用',
    'pf.friends': '好友',
    'pf.requests': '请求',
    'pf.none': '无',
    'pf.friendBrief': '{on} 在线 / {total}',
    'pf.friendCount': '{on} 在线 / 共 {total}',
    'pf.reqIncoming': '{n} 条待处理',
    'pf.reqSent': '{n} 条已发送',
    'pf.openModal': '好友与设置',
    'pf.copyFriendLink': '复制好友链接',
    'pf.signOut': '退出登录',
    'pf.setMeta': '当前登录：{user}（ID #{id}）。',
    'pf.noFriends': '暂无好友。请在上方输入呼号添加，或分享你的好友链接。',
    'pf.online': '在线',
    'pf.offline': '离线',
    'pf.removeTitle': '移除 {user}',
    'pf.removeConfirm': '确认移除？',
    'pf.reqTagIn': '收到',
    'pf.reqTagSent': '已发送',
    'pf.accept': '接受',
    'pf.decline': '拒绝',
    'pf.cancel': '取消',
    'pf.friendsUpdated': '好友列表已更新。',
    'pf.reqSentTo': '已向 {user} 发送好友请求。',

    // Copy buttons
    'common.copy': '复制',
    'common.copied': '已复制',
    'common.failed': '失败',

    // How to connect
    'conn.setupGame.aria': '选择游戏版本',
    'conn.platform.aria': '选择运行平台',
    'conn.overedvTab': 'OVEREDV',
    'conn.rpcs3Tab': 'RPCS3',
    'conn.interopTab': '其他客户端',
    'conn.game.acvFull': '装甲核心 V (BLUS30516)',
    'conn.game.acvdFull': '裁决日 (BLUS31194)',
    'conn.game.acvRegions': '装甲核心 V (BLUS30516 / BLES01440 / BLJS10150)',
    'conn.game.acvdRegions': '裁决日 (BLUS31194 / BLES01898 / BLJM61014 / PSN)',
    'conn.overedv.s1a': '安装 ',
    'conn.overedv.s1b': '。在内置安装向导中选择你的 PS3 游戏镜像 —— 官方更新补丁、PS3 系统固件与无界面构建/解密组件将自动为 ',
    'conn.overedv.s1c': ' 下载并配置。',
    'conn.overedv.s2a': '在总枢纽选择游戏机库进入整备界面。在 ',
    'conn.overedv.acctSave': '1. 账号存档 (ACCOUNT SAVE)',
    'conn.overedv.s2b': ' 中使用你的 OveredLink 呼号登录，并点击 ',
    'conn.overedv.playWorld': '启动联机模式 (WORLD + FREE BATTLE)',
    'conn.overedv.playVerdict': '启动联机模式 (VERDICT WAR + FREE BATTLE)',
    'conn.overedv.s2c': ' 使用该唯一云端同步存档体验 ',
    'conn.overedv.worldAcv': '“都市”、小队征服战与联机自由对战',
    'conn.overedv.worldAcvd': '裁决战争、阵营前线与联机自由对战',
    'conn.overedv.s2d': '，或选择 ',
    'conn.overedv.freeBattle': 'OVERED 自由对战 (OVERED FREE BATTLE)',
    'conn.overedv.s2e': '。',
    'conn.overedv.s3a': '在 ',
    'conn.overedv.indepLabel': '2. 本地存档 (LOCAL SAVES)',
    'conn.overedv.s3b': ' 中点击选用任意本地存档（世界服务器关闭），可点击 ',
    'conn.overedv.s3c': ' 进行跨端联机，或点击 ',
    'conn.overedv.launchIndep': '启动独立中继联机 (LAUNCH INDEPENDENT >>)',
    'conn.overedv.s3d': ' 进入免登录隐藏 IP 大厅。',
    'conn.overedv.autoNote': 'OveredV 会自动配置以下服务器地址，无需手动打补丁或替换密钥。',
    'conn.rpcs3.warnPrefix': 'ACV — ',
    'conn.rpcs3.warnTitle': '每个 OveredLink 账号仅限 1 份世界模式存档',
    'conn.rpcs3.warn1': ' 在两个不同存档或两台拥有不同 ',
    'conn.rpcs3.warn2': ' 文件的电脑间共用同一账号，会导致 ACV 提示“Found save data on server”并覆盖不一致的本地进度。进入世界模式前，请先备份所有 ',
    'conn.rpcs3.warn3': ' 文件夹（需完整备份整个目录，例如 ',
    'conn.rpcs3.warn4': '）；跨电脑迁移时请复制整个文件夹，或为第二名驾驶员单独注册账号。',
    'conn.rpcs3.crossplayTitle': 'Overed 跨平台联机',
    'conn.rpcs3.crossplayRest': ' 使用独立的 RPCN 服务器。“独立模式”大厅仅支持 OveredV 客户端。',
    'conn.rpcs3.s1a': '前往 ',
    'conn.rpcs3.s1Link': '驾驶员 ID',
    'conn.rpcs3.s1b': ' 注册账号。该 Overed 账号同时适用于两款游戏，且与公共 RPCN 相互独立。',
    'conn.rpcs3.s2a': '在 RPCS3 中打开 ',
    'conn.rpcs3.s2b': ' 或 ',
    'conn.rpcs3.s2c': '。在 ',
    'conn.rpcs3.s2d': ' 中填入 ',
    'conn.rpcs3.s2e': '。选中该主机后，使用你的呼号、密码及邮件验证码登录。',
    'conn.rpcs3.s3a': '右键点击 ',
    'conn.rpcs3.s3b': '，打开 ',
    'conn.rpcs3.s3c': '。将 Network Status 设为 ',
    'conn.rpcs3.s3d': '，PSN Status 设为 ',
    'conn.rpcs3.s3e': '，DNS 设为 ',
    'conn.rpcs3.s3f': '。启用 ',
    'conn.rpcs3.s3g': '，IP/Hosts 切换项留空并保存。',
    'conn.rpcs3.p2p': 'RPCS3 使用直连 P2P UDP 3658 端口。如果无法联机，请检查 UPnP 或端口转发；双重 NAT 或运营商级 NAT（CGNAT）可能会阻止直连，OveredV 客户端支持中继联机。',
    'conn.rpcs3.filesHd': '可选 · 世界模式文件',
    'conn.rpcs3.filesAria': '选择 RPCS3 补丁和密钥对应的游戏',
    'conn.rpcs3.tabAcv': 'ACV · 都市',
    'conn.rpcs3.tabAcvd': 'ACVD · 裁决战争',
    'conn.rpcs3.files1': '请使用已解包的游戏文件。在 ',
    'conn.rpcs3.files2': ' 中导入当前所选游戏的 YML 文件，启用 OveredLink 补丁并保存。先备份 ',
    'conn.rpcs3.files3': '，再替换为下方公钥。ACV 与 ACVD 必须使用各自的密钥与补丁。',
    'conn.rpcs3.usOnlyWarn': '美版专用说明：世界模式 .YML 内存补丁仅适用于美版光盘（ACV BLUS30516 v01.03 / ACVD BLUS31194 v01.02）。欧版/日版/亚版在 RPCS3 中仍可正常使用自由对战跨端联机。',
    'conn.rpcs3.dlPatchAcv': 'ACV 补丁 .YML',
    'conn.rpcs3.dlKeyAcv': 'ACV 公钥',
    'conn.rpcs3.dlPatchAcvd': 'ACVD 补丁 .YML',
    'conn.rpcs3.dlKeyAcvd': 'ACVD 公钥',
    'conn.rpcs3.switchBack1': '游玩其他游戏时请将 RPCS3 主机切换回 ',
    'conn.rpcs3.switchBack2': '。OveredLink 仅服务于装甲核心系列。',
    'conn.interop.noteTitle': '开放跨客户端网络',
    'conn.interop.note1': ' — 欢迎任何协议兼容的客户端、静态重编译项目（如 ',
    'conn.interop.note2': '）或模拟器接入 ',
    'conn.interop.note3': ' 与 ',
    'conn.interop.note4': '，让五代机社区保持互通。',
    'conn.interop.s1Title': '调试阶段请本地测试：',
    'conn.interop.s1a': ' 开发联机功能时请先在本地自建 ',
    'conn.interop.s1b': '，稳定后再将玩家指向 ',
    'conn.interop.s1c': '。欢迎提交 ',
    'conn.interop.s1Xenia': 'Xenia / Xbox 360',
    'conn.interop.s1d': ' 桥接适配 PR。',
    'conn.interop.s2Title': '对齐标题 ID 与更新版本：',
    'conn.interop.s2a': ' 使用 ',
    'conn.interop.s2b': ' 并配合 ',
    'conn.interop.s2Acv': 'ACV 01.03 更新（美/欧/日）',
    'conn.interop.s2Acvd': 'ACVD 01.02 更新与实时 HTTP 规则表（美/欧/日盘版及 PSN）',
    'conn.interop.s2c': ' 以及独立的 World RSA 密钥。',
    'conn.interop.s3Title': '模拟与公平性一致：',
    'conn.interop.s3a': ' 确保 ',
    'conn.interop.s3b': ' 动态 ',
    'conn.interop.s3c': ' 物理/冷却时间与 30 Hz PS3 端一致，并在联机时禁止修改零件规则表。',
    'conn.interop.specLink': '客户端互通规范 →',
    'conn.interop.protoLink': '传输协议文档 →',

    // Download pane
    'dl.hd': 'OveredV 客户端',
    'dl.maturityTag': 'ACV [BETA] · ACVD [ALPHA]',
    'dl.heroPrefix': '下载 OVEREDV',
    'dl.directWin': '直接下载 WINDOWS (.ZIP)',
    'dl.directLinux': '直接下载 LINUX (.APPIMAGE)',
    'dl.copySha256': '复制 SHA-256',
    'dl.shaSums': 'SHA256SUMS 校验表',
    'dl.github': '客户端 GITHUB',
    'dl.selfHost': '自建服务端',
    'dl.rpcs3Guide': 'RPCS3 · 游戏补丁与公钥 →',
    'dl.modeOveredTitle': 'OVERED 战区账号',
    'dl.modeIndepTitle': '独立模式 (INDEPENDENT)',
    'dl.modeOveredDesc': '登录即可使用 ACV 与 ACVD 的跨平台联机、好友与世界模式。',
    'dl.modeIndepDesc': '无需账号，为 OveredV 玩家提供即时隐藏 IP 的自由对战与本地多存档。',
    'dl.reqTitle': '运行要求',
    'dl.req1a': '• 自备正版提取的 ',
    'dl.req1b': '（装甲核心 V 美版）和/或 ',
    'dl.req1c': '（装甲核心：裁决日 美版）PS3 镜像',
    'dl.req2a': '• 官方 PS3 系统固件（',
    'dl.req2b': '）与更新补丁（ACV ',
    'dl.req2c': ' / ACVD ',
    'dl.req2d': ' —— 安装向导自动静默下载并解压）',
    'dl.req3a': '• 无需手动安装 RPCS3、Python 或编译器（支持 ',
    'dl.req3b': ' 与 ',
    'dl.req3c': '）',
    'dl.faq1.q': '两款游戏的世界战争有什么区别？',
    'dl.faq1.a': 'ACV 小队在“都市”8 大战区中争夺 24 个区块；ACVD 小队则代表三大阵营在 7 条“裁决战争”前线作战。两款游戏各自拥有独立的赛季与 Boss 日程，请在“世界战争”标签页切换查看当前轮换。',
    'dl.faq2.q': '为什么要使用专用 RPCN 服务器？',
    'dl.faq2.a': 'OveredLink 在独立主机上运行开源 RPCN 协议栈，使 OveredV 与 RPCS3 驾驶员可以在不影响公共 RPCN 数据库的前提下共享世界模式小队、征服战赛季和网页好友链接。OveredV 自动使用隐藏 IP 的中继路由；RPCS3 使用直连 P2P UDP 3658。',
    'dl.faq3.q': '其他重编译项目或模拟器可以接入吗？',
    'dl.faq3.a1': '可以。公共 ',
    'dl.faq3.a2': ' 和 ',
    'dl.faq3.a3': ' 服务器向任何协议兼容的客户端、静态重编译项目（如 ',
    'dl.faq3.a4': '）或模拟器开放，避免社区分裂。初期调试请先使用本地自建的 OveredLink 服务器，并遵守 ',
    'dl.faq3.a5': ' / ',
    'dl.faq3.a6': ' 规则表及 ',
    'dl.faq3.a7': ' 动态 ',
    'dl.faq3.a8': ' 同步规范；欢迎在 ',
    'dl.faq3.a9': ' 提交 Xenia / Xbox 360 桥接 PR。详见 ',
    'dl.faq3.a10': '。',

    // Bottom status cards & footer
    'bottom.aria': '网络状态与快捷入口',
    'bottom.pilotsTag': '驾驶员地图 ↗',
    'bottom.cityTag': '都市 ↗',
    'bottom.vdTag': '裁决战争 ↗',
    'bottom.lobbiesTag': '对战大厅 ↗',
    'bottom.checking': '查询中…',
    'bottom.overedOnline': '{n} 人在线 · 跨平台',
    'bottom.overedOffline': '离线',
    'bottom.notConfigured': '未配置',
    'bottom.indepSummary': '{n} 人在线 · {rooms} 个开放',
    'bottom.statusUnavailable': '状态不可用',
    'bottom.terrUnavailable': '战区不可用',
    'bottom.vdTeamOne': '{n} 支小队',
    'bottom.vdTeams': '{n} 支小队',
    'bottom.acvBlocks': '{claimed}/{total} 区块',
    'bottom.seasonSummary': '第 {n} 赛季 · {control}',
    'footer.relayMode': ' · 隐藏 IP 中继',
    'footer.zeroIp': '零 IP 日志',
    'footer.reportBug': '报告问题',
    'footer.uptimeD': '运行 {d}天 {h}小时',
    'footer.uptimeH': '运行 {h}小时 {m}分钟',
    'footer.uptimeM': '运行 {m}分钟',

    // Countdown helpers
    'time.endingSoon': '即将结束',
    'time.dLeft': '剩余 {d}天 {h}小时',
    'time.hLeft': '剩余 {h}小时 {m}分钟',
    'time.mLeft': '剩余 {m}分钟',
    'time.motdD': '{d}天 {h}小时后结束',
    'time.motdH': '{h}小时 {m}分钟后结束',
    'time.motdM': '{m}分钟后结束',

    // Bug report modal
    'bug.title': '报告问题',
    'bug.close': '关闭',
    'bug.closeAria': '关闭问题报告弹窗',
    'bug.copyBtn': '1. 复制安全诊断快照',
    'bug.copied': '诊断快照已复制。',
    'bug.copyFailed': '复制失败，请重试。',
    'bug.linkV': '2A. OveredV 客户端问题（打开 GitHub）',
    'bug.linkLink': '2B. OveredLink 服务端 / 网页问题（打开 GitHub）',
    'bug.note': '切勿包含密码、邮件验证码、游戏文件或个人 IP 地址。',

    // Pilot modal
    'modal.title': '驾驶员好友与设置',
    'modal.close': '关闭',
    'modal.closeAria': '关闭弹窗',
    'modal.tabFriends': '好友',
    'modal.tabSettings': '设置',
    'modal.copyLink': '复制链接',
    'modal.addPh': '输入要添加的呼号...',
    'modal.addAria': '要添加的驾驶员呼号',
    'modal.add': '添加',
    'modal.friendsRoster': '好友列表',
    'modal.signedIn': '已登录。',
    'modal.resetPass': '重置密码',
    'modal.signOut': '退出登录',
    'modal.deleteSummary': '删除账号',
    'modal.deleteWarn': '这将永久删除你在此 RPCN 服务器上的 OVERED 登录账号与好友列表。世界服务器上已有的世界模式驾驶员/小队记录会保留归档。请输入密码确认。',
    'modal.curPassPh': '当前密码',
    'modal.deleteBtn': '永久删除账号',
    'modal.deleting': '删除中...',

    // Generic errors
    'err.default': '请求失败，请重试。',
    'err.timeout': '请求超时，请稍后重试。',
    'err.network': '网络错误 — 无法连接服务器。',
    'err.serverStatus': '服务器错误（{status}）',
    'err.regionsUnavailable': '驾驶员位置不可用。',
    'err.noLocations': '当前在线驾驶员未上报位置。',
    'err.noPilots': '雷达上暂无驾驶员。',
    'err.gameUnknown': '（未知游戏）'
    },

    // Exact backend message/error translations (fallback keeps original string intact).
    server: {
    'Method not allowed': '请求方式不被允许',
    'Cross-origin or non-JSON request rejected': '已拒绝跨站或非 JSON 请求',
    'Web account portal is disabled on this node': '此节点未启用网页账号门户',
    'Too many attempts — wait a minute and retry': '尝试次数过多 — 请等待一分钟后重试',
    'Invalid JSON request': '无效的 JSON 请求',
    'Callsign must be 3–16 chars, start with a letter, and use only letters, digits, _ or -': '呼号须为 3–16 位，以字母开头，仅含字母、数字、_ 或 -',
    'Enter a valid email address': '请输入有效的邮箱地址',
    'Password must be 6–64 printable ASCII characters': '密码须为 6–64 位可打印 ASCII 字符',
    'Too many attempts for this account — wait a minute': '该账号操作过于频繁 — 请等待一分钟',
    'Authentication service busy — retry in a moment': '认证服务繁忙 — 请稍后重试',
    'Invalid characters in request': '请求包含无效字符',
    'Account created! Check your inbox for your first-time verification code, then sign in.': '账号已创建！请查收邮箱中的首次登录验证码后再登录。',
    'Invalid username, password, or code format': '呼号、密码或验证码格式无效',
    'Too many failed sign-in attempts — wait a few minutes': '登录失败次数过多 — 请等待几分钟',
    'Session error': '会话错误',
    'Enter your username and password': '请输入呼号和密码',
    'Too many failed attempts — wait a few minutes': '失败次数过多 — 请等待几分钟',
    'Verification code resent to your account email.': '验证码已重新发送至你的账号邮箱。',
    'Enter your username and account email': '请输入呼号和绑定邮箱',
    'If an account matches that username and email, a reset code has been sent.': '如果呼号与邮箱匹配，重置验证码已发送。',
    'Enter callsign, emailed reset code, and new password (6–64 chars)': '请输入呼号、邮件重置验证码及新密码（6–64 位）',
    'Password updated! You can now sign in with your new password.': '密码已更新！现在可以使用新密码登录。',
    'Sign in first to delete your account': '请先登录后再删除账号',
    'Session expired — sign in again': '会话已过期 — 请重新登录',
    'Username does not match signed-in account': '呼号与当前登录账号不一致',
    'Enter your password to confirm deletion': '请输入密码以确认删除',
    'Account permanently deleted.': '账号已永久删除。',
    'Sign in first to manage friends': '请先登录后再管理好友',
    'Session expired — sign in again to manage friends': '会话已过期 — 请重新登录后管理好友',
    'Enter a valid callsign (3–16 chars [A-Za-z0-9_-])': '请输入有效呼号（3–16 位字母、数字、_ 或 -）',
    'You cannot add or remove yourself': '不能添加或移除自己',
    'Too many requests — wait a minute': '请求过于频繁 — 请等待一分钟',
    'Close ACV / RPCS3 before editing friends on the web portal, or manage friends in-game.': '请先关闭 ACV / RPCS3 再在网页端修改好友，或直接在游戏内管理。',
    'Credentials changed — please sign in again.': '凭据已变更 — 请重新登录。',
    'Updated friends list.': '好友列表已更新。',
    'Malformed request': '请求格式错误',
    'Operation not enabled on this server': '此服务器未启用该操作',
    'Invalid username, email, or input format': '呼号、邮箱或输入格式无效',
    'Please wait before requesting another email (24h cooldown)': '请稍后再请求发送邮件（24 小时冷却）',
    'Invalid username or password': '呼号或密码错误',
    'Account is currently signed in elsewhere': '该账号已在别处登录',
    'First-time sign-in requires the verification code from your email': '首次登录需要输入邮箱中的验证码',
    'Account creation failed': '创建账号失败',
    'Username is already taken': '该呼号已被占用',
    'Email provider is not accepted': '不支持该邮箱服务商',
    'An account with this email already exists': '该邮箱已注册账号',
    'Account is suspended or unauthorized': '账号已被封禁或无权限',
    'Server database error': '服务器数据库错误',
    'Could not send verification email — try again shortly': '无法发送验证邮件 — 请稍后重试',
    'Pilot callsign not found': '未找到该驾驶员呼号',
    'Cannot add this pilot (blocked)': '无法添加该驾驶员（已被拉黑）',
    'Already friends with this pilot': '你们已经是好友了',
    'RPCN server rejected the request': 'RPCN 服务器拒绝了该请求'
    },

    factions: {
    'Sirius Corporation': '天狼星企业 (Sirius)',
    'Venide': '威尼德 (Venide)',
    'Evergreen Family': '常青家族 (Evergreen)',
    'Unaligned': '无阵营'
    },

    areas: {
      'North Frontier': '北部前线',
      'Northern Frontier': '北部前线',
      'Far East': '远东战线',
      'Middle East': '中东战线',
      'South Frontier': '南部前线',
      'Southern Frontier': '南部前线',
      'Mid-Continent': '中陆地区',
      'South Islands': '南部群岛',
      'New Frontier': '新前线',
      'Far-off Lands': '远境之地',
      'Frost': '北部冰原前线',
      'Sand': '中东荒漠前线',
      'Contaminated': '中陆污染区',
      'Tundra': '南部苔原群岛',
      'Border': '新前线边境',
      'Mining Sector': '采矿区',
      'Huge Canyon': '大峡谷',
      'Abandoned City': '废弃都市',
      'Alpine Base': '高山基地',
      'Executive Sector': '行政区',
      'Abandoned Facility': '废弃设施',
      'Marine Facility': '海上设施',
      'Urban Area': '城区'
    },

    bosses: {
      'Raijin': '雷神 (Raijin)',
      'St. Elmo': '圣艾尔摩 (St. Elmo)',
      'Type D No. 5': 'D型5号机 (Type D No. 5)',
      'L.L.L.': 'L.L.L.',
      'Exusia': '埃克苏西亚 (Exusia)',
      'To-605A / S / D': 'To-605A / S / D',
      'Spirit Class': '幽灵级要塞 (Spirit Class)',
      'Grey Lotus': '灰莲 (Grey Lotus)',
      'Scavenger': '拾荒者 (Scavenger)',
      'Hunter': '猎人 (Hunter)',
      'LiV': 'LiV',
      'N-WGIX/v': '黑色闪光 (N-WGIX/v)'
    }
  };

  function detectLang() {
    try {
      const saved = localStorage.getItem(STORAGE_KEY);
      if (saved === 'en' || Object.prototype.hasOwnProperty.call(LOCALES, saved)) return saved;
    } catch {}
    const nav = navigator.language || (navigator.languages && navigator.languages[0]) || '';
    return SIMPLIFIED_ZH_RE.test(nav) ? 'zh-CN' : 'en';
  }

  let lang = detectLang();

  function activeLocale() {
    return Object.prototype.hasOwnProperty.call(LOCALES, lang) ? LOCALES[lang] : null;
  }

  function format(str, vars) {
    if (!vars) return str;
    return str.replace(/\{(\w+)\}/g, (_, k) => (vars[k] !== undefined && vars[k] !== null ? String(vars[k]) : ''));
  }

  function t(key, vars, fallback) {
    const loc = activeLocale();
    if (loc && loc.ui && Object.prototype.hasOwnProperty.call(loc.ui, key)) {
      return format(loc.ui[key], vars);
    }
    return format(fallback !== undefined ? fallback : key, vars);
  }

  function translateServerText(msg) {
    const loc = activeLocale();
    if (!msg || !loc || !loc.server) return msg;
    const s = String(msg).trim();
    if (Object.prototype.hasOwnProperty.call(loc.server, s)) return loc.server[s];
    let m = /^Friend request sent to (.+)\.$/.exec(s);
    if (m) return `已向 ${m[1]} 发送好友请求。`;
    m = /^You are now friends with (.+)\.$/.exec(s);
    if (m) return `你已成为 ${m[1]} 的好友。`;
    m = /^Removed (.+)\.$/.exec(s);
    if (m) return `已移除 ${m[1]}。`;
    m = /^World Mode \((.+)\) is not enabled on this server$/.exec(s);
    if (m) return `此服务器未启用世界模式（${m[1]}）`;
    return msg;
  }

  function translateFaction(name) {
    const loc = activeLocale();
    if (!name || !loc || !loc.factions) return name;
    return loc.factions[name] || name;
  }

  function translateArea(name) {
    const loc = activeLocale();
    if (!name || !loc || !loc.areas) return name;
    return loc.areas[name] || name;
  }

  function translateBoss(name) {
    const loc = activeLocale();
    if (!name || !loc || !loc.bosses) return name;
    return loc.bosses[name] || name;
  }

  function translateBlock(name) {
    const loc = activeLocale();
    if (!name || !loc || !loc.areas) return name;
    const s = String(name).trim();
    for (const [en, zh] of Object.entries(loc.areas)) {
      if (s.startsWith(en + ' ')) {
        return zh + s.slice(en.length);
      }
    }
    const m = /^Block\s*#?(\d+.*)$/i.exec(s);
    if (m) return `区块 #${m[1]}`;
    return s;
  }

  function translateSeason(name) {
    if (!name || lang !== 'zh-CN') return name;
    const s = String(name).trim();
    let m = /^Verdict War Season\s+(\d+)(.*)$/i.exec(s);
    if (m) return `裁决战争 第 ${m[1]} 赛季${m[2]}`;
    m = /^Season\s+(\d+)(.*)$/i.exec(s);
    if (m) return `第 ${m[1]} 赛季${m[2]}`;
    return name;
  }

  function rememberAttr(el, attr) {
    let map = origAttrs.get(el);
    if (!map) {
      map = Object.create(null);
      origAttrs.set(el, map);
    }
    if (!(attr in map)) map[attr] = el.getAttribute(attr);
    return map[attr];
  }

  function updateToggleBtn() {
    const btn = document.getElementById('btn-lang-toggle');
    if (!btn) return;
    if (lang === 'zh-CN') {
      btn.textContent = 'EN';
      btn.setAttribute('aria-label', 'Switch language to English');
      btn.title = 'Switch to English';
    } else {
      btn.textContent = '中文';
      btn.setAttribute('aria-label', '切换界面语言为简体中文');
      btn.title = '切换为简体中文';
    }
  }

  function applyDom() {
    document.documentElement.lang = lang;
    const loc = activeLocale();
    const ui = loc && loc.ui ? loc.ui : null;

    if (origTitle === null) origTitle = document.title;
    document.title = ui && Object.prototype.hasOwnProperty.call(ui, 'meta.pageTitle') ? ui['meta.pageTitle'] : origTitle;

    const metaDesc = document.querySelector('meta[name="description"]');
    if (metaDesc) {
      if (origDesc === null) origDesc = metaDesc.getAttribute('content') || '';
      metaDesc.setAttribute(
        'content',
        ui && Object.prototype.hasOwnProperty.call(ui, 'meta.pageDesc') ? ui['meta.pageDesc'] : origDesc
      );
    }

    document.querySelectorAll('[data-i18n]').forEach(el => {
      if (!origText.has(el)) origText.set(el, el.textContent);
      const key = el.dataset.i18n;
      el.textContent = ui && Object.prototype.hasOwnProperty.call(ui, key)
        ? ui[key]
        : origText.get(el);
    });

    const attrPairs = [
      ['data-i18n-placeholder', 'placeholder'],
      ['data-i18n-title', 'title'],
      ['data-i18n-aria', 'aria-label']
    ];
    for (const [dataAttr, realAttr] of attrPairs) {
      document.querySelectorAll('[' + dataAttr + ']').forEach(el => {
        const orig = rememberAttr(el, realAttr);
        const key = el.getAttribute(dataAttr);
        const val = ui && Object.prototype.hasOwnProperty.call(ui, key) ? ui[key] : orig;
        if (val === null) el.removeAttribute(realAttr);
        else el.setAttribute(realAttr, val);
      });
    }

    updateToggleBtn();
  }

  function setLang(next) {
    const normalized = Object.prototype.hasOwnProperty.call(LOCALES, next) ? next : 'en';
    lang = normalized;
    try { localStorage.setItem(STORAGE_KEY, lang); } catch {}
    applyDom();
    document.dispatchEvent(new CustomEvent('overedlink:langchange', { detail: { lang } }));
  }

  function toggleLang() {
    setLang(lang === 'zh-CN' ? 'en' : 'zh-CN');
  }

  window.OveredI18n = {
    getLang: () => lang,
    isZh: () => lang === 'zh-CN',
    setLang,
    toggleLang,
    t,
    translateServerText,
    translateFaction,
    translateArea,
    translateBoss,
    translateBlock,
    translateSeason,
    applyDom
  };

  function bindToggle() {
    applyDom();
    const btn = document.getElementById('btn-lang-toggle');
    if (btn && !btn.dataset.i18nBound) {
      btn.dataset.i18nBound = '1';
      btn.addEventListener('click', toggleLang);
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', bindToggle, { once: true });
  } else {
    bindToggle();
  }
})();
