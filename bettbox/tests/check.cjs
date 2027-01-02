// Synthetic fixtures only: never read subscription URLs or credentials.
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const source = fs.readFileSync(path.join(__dirname, '..', 'MyClash-Local.js'), 'utf8');
const seed = () => ({
  proxies: [{ name: 'US Test', type: 'socks5', server: 'node.airport.example.com', port: 1080 }],
  hosts: { 'airport.example.com': 'entry.example.net' },
});
function run(input = seed(), options = {}, profileName, globals = {}) {
  const context = vm.createContext({ input, options, profileName, ...globals });
  vm.runInContext(source + '\nObject.assign(ruleOptionsEnable, options); result = main(input, profileName);', context, { timeout: 5000 });
  return JSON.parse(JSON.stringify(context.result));
}
let count = 0;
function test(name, fn) { fn(); console.log('PASS ' + name); count++; }
function references(cfg) {
  const groups = new Set(['DIRECT', 'REJECT', 'REJECT-DROP', 'PASS', 'COMPATIBLE', ...cfg.proxies.map(p => p.name), ...cfg['proxy-groups'].map(g => g.name)]);
  for (const group of cfg['proxy-groups']) {
    for (const name of group.proxies || []) assert(groups.has(name), `${group.name} -> missing ${name}`);
    if (group['default-selected']) assert(group.proxies.includes(group['default-selected']));
  }
  for (const rule of cfg.rules) {
    const parts = rule.split(',');
    const target = parts[parts.length - (parts.at(-1) === 'no-resolve' ? 2 : 1)];
    assert(groups.has(target), `missing rule target ${target}`);
    for (const match of rule.matchAll(/RULE-SET,([^,)]+)/g)) assert(cfg['rule-providers'][match[1]], `missing ${match[1]}`);
  }
  for (const field of ['nameserver', 'default-nameserver', 'proxy-server-nameserver', 'direct-nameserver']) {
    for (const resolver of cfg.dns[field]) {
      assert(resolver.startsWith('https://'), `${field}: unencrypted resolver`);
      assert(groups.has(resolver.split('#')[1]), `${field}: invalid resolver outbound`);
    }
  }
  for (const key of Object.keys(cfg.dns['nameserver-policy'])) {
    if (key.startsWith('rule-set:')) for (const name of key.slice(9).split(',')) assert(cfg['rule-providers'][name]);
  }
  for (const key of cfg.dns['fake-ip-filter']) {
    if (key.startsWith('rule-set:')) assert(cfg['rule-providers'][key.slice(9)], `missing fake-IP provider ${key}`);
  }
}
test('full mode: all routing, DNS and group references resolve', () => references(run()));
test('minimal mode: Telegram falls back to default proxy', () => {
  const cfg = run(seed(), { 极简国内外分流模式: true }); references(cfg);
  assert(cfg.rules.includes('PROCESS-NAME,Telegram.exe,默认代理'));
  assert(cfg['proxy-groups'].some(g => g.name === '自动选择'));
});
test('Telegram group disabled: no dangling reference', () => references(run(seed(), { Telegram: false })));
test('all service options disabled: DNS still has every provider', () => {
  const keys = ['FCM','YouTube','Google','AI','GitHub','Microsoft','Apple','Telegram','Steam','TikTok','Twitter','Reddit','Meta','Line','Netflix','Emby','PikPak','Spotify','Crypto','PayPal','Patreon','EHentai','Cloudflare','AdBlock'];
  references(run(seed(), Object.fromEntries(keys.map(k => [k, false]))));
});
test('general queries stay on IP DoH via proxy, with no direct fallback', () => {
  const { dns, tun } = run();
  assert.deepEqual(dns.nameserver, ['https://1.1.1.1/dns-query#默认代理', 'https://8.8.8.8/dns-query#默认代理']);
  assert(!dns.fallback); assert(!/"system(?::\/\/)?"/.test(JSON.stringify(dns)));
  assert(dns['direct-nameserver'].every(s => s.endsWith('#DIRECT')));
  assert.equal(tun['strict-route'], true);
  assert.deepEqual(tun['dns-hijack'], ['any:53', 'tcp://any:53']);
});
test('broad subscription DNS policy cannot spill into business queries', () => {
  const input = seed(); input.dns = { 'nameserver-policy': { '+.com': ['10.20.0.53'] } };
  const cfg = run(input); const policy = cfg.dns['nameserver-policy'];
  assert(!Object.hasOwn(policy, '+.com'));
  assert.deepEqual(policy['node.airport.example.com'], ['10.20.0.53']);
  assert.deepEqual(cfg.dns['proxy-server-nameserver-policy']['+.com'], ['10.20.0.53']);
});
test('public DNS is not mistaken for airport private DNS', () => {
  const input = seed(); input.dns = { nameserver: ['https://one.one.one.one/dns-query', 'https://doh.360.cn/dns-query'] };
  assert(!run(input).dns['proxy-server-nameserver-policy']);
});
test('new public resolver hosts are filtered without stripping lookalike private resolvers', () => {
  const input = seed();
  input.dns = {
    nameserver: [
      'https://DNS.SB./dns-query',
      'https://doh.sb:443/dns-query',
      'https://doh.sb.airport.example.com/dns-query',
      'https://resolver.airport.example.com/dns.sb',
      'https://controld.airport.example.com/dns-query',
    ],
  };
  const cfg = run(input);
  assert.deepEqual(cfg.dns['nameserver-policy']['node.airport.example.com'], [
    'https://doh.sb.airport.example.com/dns-query',
    'https://resolver.airport.example.com/dns.sb',
    'https://controld.airport.example.com/dns-query',
  ]);
  assert(!Object.hasOwn(cfg.dns['nameserver-policy'], '*'));
  assert.equal(cfg.ntp.interval, 360);
});
test('private DNS remains available to node domains', () => {
  const input = seed(); input.dns = { nameserver: ['10.20.0.53'] };
  const cfg = run(input);
  assert.deepEqual(cfg.dns['nameserver-policy']['node.airport.example.com'], ['10.20.0.53']);
  assert.deepEqual(cfg.hosts['airport.example.com'], 'entry.example.net');
});
test('hosts rewriting preserves airport node entry and custom hosts', () => {
  const input = seed(); input.hosts['node.airport.example.com'] = 'entry.airport.example.net';
  input.dns = { listen: '0.0.0.0:53', 'proxy-server-nameserver': ['127.0.0.1'] };
  const cfg = run(input);
  assert.equal(cfg.proxies[0].server, 'entry.airport.example.net');
  assert.equal(cfg.hosts['node.airport.example.com'], 'entry.airport.example.net');
});
test('empty node resolver rewrites hosts for absent, null, scalar and array blanks', () => {
  for (const mode of ['absent', undefined, null, [], '', '  ', [null, '', '  ']]) {
    const input = seed();
    input.hosts['node.airport.example.com'] = 'entry.airport.example.net';
    if (mode !== 'absent') input.dns = { 'proxy-server-nameserver': mode };
    const cfg = run(input);
    assert.equal(cfg.proxies[0].server, 'entry.airport.example.net');
    assert.equal(cfg.hosts['node.airport.example.com'], 'entry.airport.example.net');
    references(cfg);
  }
});
test('partial node policy extends only to eligible node domains', () => {
  const input = seed();
  input.proxies = ['source.edge.example.net', 'other.edge.example.net', 'dedicated.edge.example.net']
    .map((server, index) => ({ ...input.proxies[0], name: 'US Test ' + index, server }));
  input.hosts = { 'source.edge.example.net': 'mapped.cdn.example.net' };
  input.dns = {
    listen: '0.0.0.0:7874',
    nameserver: '10.1.0.53',
    'proxy-server-nameserver': ['10.2.0.53'],
    'proxy-server-nameserver-policy': {
      'source.edge.example.net': 'udp://127.0.0.1:7874',
      '+.dedicated.edge.example.net': ['10.3.0.53'],
    },
  };
  const output = run(input);
  const policy = output.dns['nameserver-policy'];
  assert(output.proxies.some(proxy => proxy.server === 'mapped.cdn.example.net'));
  assert(!output.proxies.some(proxy => proxy.server === 'source.edge.example.net'));
  assert.equal(output.hosts['source.edge.example.net'], 'mapped.cdn.example.net');
  assert.deepEqual(policy['other.edge.example.net'], ['10.2.0.53']);
  assert.deepEqual(policy['dedicated.edge.example.net'], ['10.3.0.53']);
  for (const key of ['source.edge.example.net', 'mapped.cdn.example.net', '+.dedicated.edge.example.net', '*']) {
    assert(!Object.hasOwn(policy, key));
  }
  references(output);
});
test('listener rewrites require matching host and port, including equivalent IPv6 forms', () => {
  const node = 'node.airport.example.com';
  const mapped = 'entry.airport.example.net';
  for (const [listen, resolver, expected] of [
    [undefined, 'udp://127.0.0.1:7874', node],
    ['0.0.0.0:53', 'udp://127.0.0.1:7874', node],
    ['10.0.0.1:53', 'udp://10.0.0.1:5353', node],
    ['[::]:7874', 'udp://[0:0:0:0:0:0:0:1]:7874', mapped],
    ['[::1]:7874', 'udp://[::1]:53', node],
  ]) {
    const input = seed();
    input.hosts[node] = mapped;
    input.dns = { listen, 'proxy-server-nameserver': resolver };
    const cfg = run(input);
    assert.equal(cfg.proxies[0].server, expected);
    if (expected === node) assert.deepEqual(cfg.dns['nameserver-policy'][node], [resolver]);
    else assert(!Object.hasOwn(cfg.dns['nameserver-policy'], mapped));
  }
});
test('node resolvers and policies stay paired and exclude obsolete mixed listeners', () => {
  const input = seed();
  const node = input.proxies[0].server;
  input.dns = {
    listen: '0.0.0.0:7874',
    nameserver: ['10.1.0.53'],
    'nameserver-policy': { [node]: '10.1.0.54' },
    'proxy-server-nameserver': ['10.2.0.53'],
  };
  const cfg = run(input);
  assert.deepEqual(cfg.dns['nameserver-policy'][node], ['10.2.0.53']);
  assert.deepEqual(cfg.dns['proxy-server-nameserver-policy'], { [node]: ['10.2.0.53'] });
  input.dns['proxy-server-nameserver-policy'] = { [node]: ['udp://127.0.0.1:7874', '10.2.0.54'] };
  const mixed = run(input);
  assert.equal(mixed.proxies[0].server, node);
  assert(!Object.hasOwn(mixed.dns['nameserver-policy'], node));
  assert(!mixed.dns['proxy-server-nameserver-policy']);
});
test('public IPv6 resolvers normalize and resolver paths do not determine provider identity', () => {
  const input = seed();
  const privateUrl = 'https://resolver.example.org/alidns?tag=doh.pub';
  input.dns = { nameserver: [privateUrl, 'https://[2001:4860:4860:0:0:0:0:8888]/dns-query'] };
  assert.deepEqual(run(input).dns['nameserver-policy'][input.proxies[0].server], [privateUrl]);
});
test('infer no loopback DNS from ordinary resolvers and preserve independent node DNS', () => {
  const local = 'udp://[::ffff:127.0.0.2]:5353';
  const input = seed();
  input.dns = { listen: '0.0.0.0:7874', nameserver: [local, '10.1.0.53'] };
  const node = input.proxies[0].server;
  assert.deepEqual(run(input).dns['nameserver-policy'][node], ['10.1.0.53']);
  input.dns['proxy-server-nameserver'] = [local];
  assert.deepEqual(run(input).dns['nameserver-policy'][node], [local]);
  input.dns.listen = '0.0.0.0:5353';
  assert(!Object.hasOwn(run(input).dns['nameserver-policy'], node));
});
test('scalar private resolver remains node-only and prevents unintended hosts rewrite', () => {
  const input = seed();
  input.hosts['node.airport.example.com'] = 'entry.airport.example.net';
  input.dns = {
    'proxy-server-nameserver': '10.20.0.53',
    'proxy-server-nameserver-policy': { '+.com': '10.20.0.53' },
  };
  const cfg = run(input);
  assert.equal(cfg.proxies[0].server, 'node.airport.example.com');
  assert.equal(cfg.dns['nameserver-policy']['node.airport.example.com'], '10.20.0.53');
  assert(!Object.hasOwn(cfg.dns['nameserver-policy'], '+.com'));
  assert.deepEqual(cfg.dns['proxy-server-nameserver-policy'], { '+.com': '10.20.0.53' });
  references(cfg);
});
test('scalar loopback resolver retains listen-triggered hosts rewrite', () => {
  const input = seed();
  input.hosts['node.airport.example.com'] = 'entry.airport.example.net';
  input.dns = { listen: '0.0.0.0:53', 'proxy-server-nameserver': '127.0.0.1' };
  const cfg = run(input);
  assert.equal(cfg.proxies[0].server, 'entry.airport.example.net');
  references(cfg);
});
test('game/Steam/Telegram custom routes and CN safety net survive merge', () => {
  const cfg = run();
  for (const rule of ['PROCESS-NAME,javaw.exe,直连','PROCESS-NAME,Minecraft.exe,直连','PROCESS-NAME,YuanShen.exe,直连','PROCESS-NAME,steamwebhelper.exe,默认代理','PROCESS-NAME,steam.exe,直连','PROCESS-NAME,Telegram.exe,Telegram','GEOSITE,cn,直连','GEOIP,CN,直连']) assert(cfg.rules.includes(rule), rule);
  assert(!cfg.rules.some(r => r.startsWith('GEOIP,SG,')));
});
test('Taiwan and residential groups work; chain proxy remains off by default', () => {
  const cfg = run({ proxies: [{ name: 'T\u200bW 家宽 Test', type: 'socks5', server: '192.0.2.1', port: 1080 }] });
  assert(cfg['proxy-groups'].some(g => g.name.includes('台湾')));
  assert(cfg['proxy-groups'].some(g => g.name.includes('家宽节点')));
  assert(!cfg['proxy-groups'].some(g => g.name.includes('链式')));
});
test('cleaning invisible characters keeps distinct entries and their dialer targets', () => {
  const hidden = 'H\u200bK 01';
  for (const reverse of [false, true]) {
    const entries = [hidden, 'HK 01', 'U\u200bS 03', 'JP 04'].map((name, i) => ({
      name, type: 'socks5', server: '192.0.2.1', port: 1080 + i,
    }));
    entries[2]['dialer-proxy'] = hidden;
    entries[3]['dialer-proxy'] = 'HK 01';
    const cfg = run({ proxies: reverse ? entries.reverse() : entries });
    references(cfg);
    const byPort = port => cfg.proxies.find(p => p.port === port);
    assert(byPort(1080) && byPort(1081));
    assert.notEqual(byPort(1080).name, byPort(1081).name);
    assert.equal(byPort(1081).name, '🇭🇰 HK 01');
    assert.equal(byPort(1082).name, '🇺🇸 US 03');
    assert.equal(byPort(1082)['dialer-proxy'], byPort(1080).name);
    assert.equal(byPort(1083)['dialer-proxy'], byPort(1081).name);
    const hk = cfg['proxy-groups'].find(g => g.name === '香港');
    for (const port of [1080, 1081]) assert(hk.proxies.includes(byPort(port).name));
  }
});
test('rate and home switches are independent and keep local routes and nodes', () => {
  const input = { proxies: ['HK 0.3x', 'US 3x', 'JP 家宽'].map((name, i) => ({
    name, type: 'socks5', server: '192.0.2.1', port: 1080 + i,
  })) };
  const full = run(input);
  const keys = ['低倍率节点', '高倍率节点', '家宽节点'];
  for (const off of keys) {
    const cfg = run(input, { [off]: false });
    references(cfg);
    for (const key of keys) {
      for (const suffix of ['', '-自动选择']) {
        assert.equal(cfg['proxy-groups'].some(g => g.name === key + suffix), key !== off);
      }
    }
    assert.deepEqual(cfg.proxies, full.proxies);
    assert.deepEqual(cfg.rules, full.rules);
    assert.deepEqual(cfg.dns, full.dns);
    assert.deepEqual(cfg['proxy-groups'].find(g => g.name === '负载均衡'),
      full['proxy-groups'].find(g => g.name === '负载均衡'));
  }
});
test('domain routing precedes service IP fallbacks; Synology remains direct', () => {
  const cfg = run();
  assert(cfg.rules.includes('RULE-SET,synology,直连'));
  const github = cfg.rules.indexOf('RULE-SET,github,GitHub');
  const googleIp = cfg.rules.indexOf('RULE-SET,google_ip,Google');
  assert(github >= 0 && googleIp > github);
  assert(cfg['rule-providers'].emby.url.includes('appshubcc/bett-rules@meta/geo/geosite/category-emby.mrs'));
});
test('both QUIC settings keep valid DNS and rule providers', () => {
  const enabled = run();
  const disabled = run(seed(), { 屏蔽代理QUIC流量: false });
  for (const cfg of [enabled, disabled]) {
    references(cfg);
    assert(!cfg['rule-providers'].cn_additional);
    assert(cfg.dns['fake-ip-filter'].includes('rule-set:cn'));
  }
  assert(enabled.rules.some(rule => rule.includes('(DST-PORT,443)') && rule.includes('(RULE-SET,cn)')));
  assert(!disabled.rules.some(rule => rule.includes('(DST-PORT,443)')));
});
test('service DNS policies use encrypted IP resolvers through the matching groups', () => {
  const cfg = run();
  references(cfg);
  const policy = cfg.dns['nameserver-policy'];
  const expected = {
    youtube: 'YouTube',
    google: 'Google',
    ai: 'AI',
    github: 'GitHub',
    telegram: 'Telegram',
    tiktok: 'TikTok',
    twitter: 'Twitter',
    reddit: 'Reddit',
    meta: 'Meta',
    line: 'Line',
    netflix: 'Netflix',
    cryptocurrency: 'Crypto',
    paypal: 'PayPal',
    patreon: 'Patreon',
  };
  for (const [provider, group] of Object.entries(expected)) {
    assert.equal(cfg['rule-providers'][provider].behavior, 'domain');
    assert.deepEqual(policy[`rule-set:${provider}`], [
      `https://1.1.1.1/dns-query#${group}`,
      `https://8.8.8.8/dns-query#${group}`,
    ]);
    assert(cfg['proxy-groups'].some(g => g.name === group), `missing DNS policy group ${group}`);
  }
  for (const provider of ['googlefcm', 'microsoft', 'apple', 'steam', 'emby', 'pikpak', 'spotify', 'ehentai', 'category-ads', 'google_ip']) {
    assert(!(`rule-set:${provider}` in policy), `unexpected DNS policy ${provider}`);
  }
  for (const provider of ['private', 'cn', 'geolocation-cn', 'games_download_cn']) {
    assert.deepEqual(policy[`rule-set:${provider}`], cfg.dns['direct-nameserver']);
  }
  const keys = Object.keys(policy);
  assert(keys.indexOf('+.weixin.qq.com') < keys.indexOf('rule-set:youtube'));
  assert(keys.indexOf('rule-set:youtube') < keys.indexOf('rule-set:cn'));
  assert(!('douyin' in cfg['rule-providers']));
  assert(!('rule-set:douyin' in policy));
});
test('service DNS policies honor group switches, mode and group membership', () => {
  const full = run();
  const directGroups = ['FCM', 'Microsoft', 'Apple', 'Steam', 'Emby', 'PikPak', 'Spotify', 'EHentai'];
  for (const group of directGroups) {
    assert(full['proxy-groups'].find(g => g.name === group).proxies.includes('直连'), group);
  }
  const disabled = run(seed(), { Google: false, YouTube: false, Telegram: false, AdBlock: false, 负载均衡: false });
  references(disabled);
  for (const provider of ['google', 'youtube', 'telegram', 'category-ads']) {
    assert(!(`rule-set:${provider}` in disabled.dns['nameserver-policy']));
  }
  const minimal = run(seed(), { 极简国内外分流模式: true });
  references(minimal);
  for (const provider of ['youtube', 'google', 'ai', 'github', 'telegram', 'cryptocurrency', 'patreon']) {
    assert(!(`rule-set:${provider}` in minimal.dns['nameserver-policy']));
  }
  assert.deepEqual(minimal.dns['nameserver-policy']['rule-set:cn'], minimal.dns['direct-nameserver']);
  assert.deepEqual(minimal.dns['nameserver-policy']['+.weixin.qq.com'], minimal.dns['direct-nameserver']);
});
test('native WeChat IP-only uploads bypass QUIC and overseas rules', () => {
  for (const options of [{}, { 极简国内外分流模式: true }]) {
    const cfg = run(seed(), options);
    assert.equal(cfg['find-process-mode'], 'always');
    const quic = cfg.rules.findIndex(rule => rule.includes('(DST-PORT,443)'));
    const overseas = cfg.rules.indexOf('RULE-SET,geolocation-!cn,默认代理');
    for (const process of ['WeChat', 'WeChatHelper', 'WeChatAppEx', 'Weixin', 'WeChat.exe', 'Weixin.exe']) {
      const at = cfg.rules.indexOf(`PROCESS-NAME,${process},DIRECT`);
      assert(at >= 0 && at < quic && at < overseas, process);
    }
    const rule = cfg.rules.find(rule => rule.startsWith('PROCESS-PATH-REGEX,'));
    const pattern = new RegExp(rule.split(',')[1]);
    assert(pattern.test('/Applications/WeChat.app/Contents/MacOS/WeChat'));
    assert(pattern.test('/Users/test/Applications/Weixin.app/Contents/MacOS/Weixin'));
    assert(!pattern.test('/Applications/Unrelated.app/Contents/MacOS/WeChat'));
    for (const domain of ['qpic.cn', 'qlogo.cn', 'weixin.qq.com', 'wxapp.tc.qq.com']) {
      const at = cfg.rules.indexOf(`DOMAIN-SUFFIX,${domain},DIRECT`);
      assert(at >= 0 && at < quic && at < overseas, domain);
      assert(cfg.dns['fake-ip-filter'].includes(`+.${domain}`));
      assert.deepEqual(cfg.dns['nameserver-policy'][`+.${domain}`], cfg.dns['direct-nameserver']);
    }
    references(cfg);
  }
});
test('upstream priority: local exceptions, ads, domestic domains, domestic IP, service IP', () => {
  const cfg = run();
  const position = rule => { const at = cfg.rules.indexOf(rule); assert(at >= 0, rule); return at; };
  const ads = position('RULE-SET,category-ads,AdBlock');
  assert(position('PROCESS-NAME,WeChat,DIRECT') < ads);
  assert(position('DOMAIN-SUFFIX,kryptex.network,DIRECT') < ads);
  assert(position('PROCESS-NAME,javaw.exe,直连') < ads);
  assert(position('RULE-SET,private,直连') < ads);
  assert(ads < position('RULE-SET,geolocation-cn,直连'));
  assert(position('RULE-SET,cn_ip,直连') < position('RULE-SET,google_ip,Google'));
  assert(position('RULE-SET,private_ip,直连') < position('RULE-SET,google_ip,Google'));
  assert(!run(seed(), { AdBlock: false }).rules.includes('RULE-SET,category-ads,AdBlock'));
});
test('private IPs and domestic game downloads match early without changing the fallback', () => {
  for (const minimal of [false, true]) {
    const cfg = run(seed(), { 极简国内外分流模式: minimal });
    const privateIp = cfg.rules.indexOf('RULE-SET,private_ip,直连,no-resolve');
    const domestic = cfg.rules.indexOf('RULE-SET,geolocation-cn,直连');
    const downloads = cfg.rules.indexOf('RULE-SET,games_download_cn,直连');
    const overseas = cfg.rules.indexOf('RULE-SET,geolocation-!cn,默认代理');
    assert(privateIp > cfg.rules.indexOf('PROCESS-NAME,WeChat,DIRECT'));
    assert(privateIp < domestic && domestic < downloads && downloads < overseas);
    assert(cfg.rules.indexOf('RULE-SET,private_ip,直连') > overseas);
    assert.deepEqual(cfg.rules.slice(-2), [
      minimal ? 'MATCH,默认代理' : 'MATCH,漏网之鱼',
      'NETWORK,UDP,REJECT',
    ]);
    assert.equal(cfg.rules.filter(rule => rule.startsWith('MATCH,')).length, 1);
    assert.equal(cfg.rules.indexOf('NETWORK,UDP,REJECT'), cfg.rules.length - 1);
    assert.equal(cfg['rule-providers'].games_download_cn.behavior, 'domain');
    assert.deepEqual(cfg.dns['nameserver-policy']['rule-set:games_download_cn'], cfg.dns['direct-nameserver']);
  }
});
test('upstream probes: timeout 5s, automatic-only interval and manual-first ordering', () => {
  const cfg = run();
  for (const group of cfg['proxy-groups']) {
    assert.equal(group.timeout, 5000);
    if (group.type === 'select') {
      assert(!Object.hasOwn(group, 'interval'));
      assert(!Object.hasOwn(group, 'lazy'));
    } else {
      assert.equal(group.interval, 600);
      assert.equal(group.lazy, true);
      if (group.type === 'url-test') assert.equal(group.tolerance, 30);
    }
  }
  const manual = cfg['proxy-groups'].findIndex(g => g.name.includes('美国') && g.type === 'select');
  const auto = cfg['proxy-groups'].findIndex(g => g.name.includes('美国') && g.type === 'url-test');
  assert(manual >= 0 && auto > manual);
});
test('low-rate matcher distinguishes fractional x0.x names from actual low-rate nodes', () => {
  const names = ['🇺🇸 Low 0.3x', '🇺🇸 Regular x0.7', '🇺🇸 Low 50x0', '🇺🇸 Regular 10x0.7', '🇺🇸 Trial free'];
  const input = { proxies: names.map((name, i) => ({ name, type: 'socks5', server: `192.0.2.${i + 1}`, port: 1080 })) };
  const cfg = run(input);
  const low = cfg['proxy-groups'].find(g => g.name === '低倍率节点');
  assert(low);
  for (const name of ['🇺🇸 Low 0.3x', '🇺🇸 Low 50x0', '🇺🇸 Trial free']) assert(low.proxies.includes(name), name);
  for (const name of ['🇺🇸 Regular x0.7', '🇺🇸 Regular 10x0.7']) assert(!low.proxies.includes(name), name);
  references(cfg);
});
test('zero-rate markers require whitespace or end of name, including when filtering', () => {
  const zero = ['🇺🇸 A x0', '🇺🇸 B ×0 test'];
  const regular = ['🇺🇸 C x01', '🇺🇸 D x0abc', '🇺🇸 E ×0-1', '🇺🇸 F x0.7'];
  const input = { proxies: [...zero, ...regular].map((name, index) => ({
    name, type: 'socks5', server: '192.0.2.1', port: 1080 + index,
  })) };
  const full = run(input);
  references(full);
  const low = full['proxy-groups'].find(group => group.name === '低倍率节点-自动选择');
  assert.deepEqual(low.proxies, zero);
  for (const minimal of [false, true]) {
    const filtered = run(input, { 极简国内外分流模式: minimal, 过滤低倍率节点: true });
    references(filtered);
    assert.deepEqual(filtered.proxies.filter(proxy => proxy.type === 'socks5').map(proxy => proxy.name), regular);
  }
});
test('invalid proxies fields follow the empty subscription error path', () => {
  for (const proxies of [null, 42, 'bad', {}, { name: 'US invalid' }, []]) {
    assert.throws(() => run({ proxies }), /配置文件中未找到任何代理节点/);
  }
});
test('local Bilibili PCDN host mappings survive upstream cleanup and override subscription values', () => {
  const input = seed();
  input.hosts['+.mcdn.bilivideo.cn'] = ['203.0.113.9'];
  const cfg = run(input);
  references(cfg);
  for (const [host, value] of [
    ['+.mcdn.bilivideo.com', ['0.0.0.0']],
    ['+.mcdn.bilivideo.cn', ['0.0.0.0']],
    ['+.edge.mountaintoys.cn', ['0.0.0.0']],
    ['+.h2.smtcdns.net', ['0.0.0.0']],
  ]) {
    assert.deepEqual(cfg.hosts[host], value, host);
  }
  assert.deepEqual(cfg.hosts['airport.example.com'], 'entry.example.net');
});
test('full mode preserves the local load-balancing group without changing default selections', () => {
  const input = () => ({
    proxies: [
      { name: 'US A', type: 'socks5', server: '192.0.2.1', port: 1080 },
      { name: 'HK B', type: 'socks5', server: '192.0.2.2', port: 1080 },
    ],
  });
  const full = run(input());
  const disabled = run(input(), { 负载均衡: false });
  const minimal = run(input(), { 极简国内外分流模式: true });
  for (const cfg of [full, disabled, minimal]) references(cfg);
  const group = (cfg, name) => cfg['proxy-groups'].find(g => g.name === name);
  const balance = group(full, '负载均衡');
  assert.equal(balance.type, 'load-balance');
  assert.equal(balance.strategy, 'sticky-sessions');
  assert.equal(balance.hidden, true);
  assert.equal(balance['exclude-type'], 'direct');
  assert.deepEqual(balance.proxies, ['🇺🇸 US A', '🇭🇰 HK B']);
  assert.deepEqual(balance.proxies, full.proxies.filter(p => p.type !== 'direct').map(p => p.name));
  for (const name of ['GLOBAL', '默认代理', 'AI', 'GitHub', 'Telegram']) {
    const enabled = group(full, name);
    const off = group(disabled, name);
    assert.equal(enabled.proxies.filter(p => p === '负载均衡').length, 1);
    assert.deepEqual(enabled.proxies.filter(p => p !== '负载均衡'), off.proxies);
    assert.equal(enabled['default-selected'] ?? enabled.proxies[0], off['default-selected'] ?? off.proxies[0]);
  }
  for (const cfg of [disabled, minimal]) {
    assert(!group(cfg, '负载均衡'));
    assert(!cfg['proxy-groups'].some(g => g.proxies.includes('负载均衡')));
  }
  assert.deepEqual(full.rules, disabled.rules);
  assert.deepEqual(full.dns, disabled.dns);
});
test('optional regions keep distinct labels, dialer references and original membership when disabled', () => {
  const regions = ['英国', '法国', '加拿大', '澳大利亚', '俄罗斯', '印度', '马来西亚'];
  const names = [...regions.map(region => region + ' 01'), '🇬🇧 英国 01', 'UK 02'];
  const proxies = names.map((name, index) => ({ name, type: 'socks5', server: '192.0.2.1', port: 1080 + index }));
  proxies[1]['dialer-proxy'] = names[0];
  proxies[2]['dialer-proxy'] = names[7];
  for (const enabled of [false, true]) {
    const options = enabled ? Object.fromEntries(regions.map(region => [region, true])) : {};
    const cfg = run({ proxies }, options);
    references(cfg);
    const nodes = cfg.proxies.filter(proxy => proxy.type === 'socks5');
    assert.deepEqual(nodes.map(proxy => proxy.name), names);
    assert.equal(nodes[1]['dialer-proxy'], names[0]);
    assert.equal(nodes[2]['dialer-proxy'], names[7]);
    const groups = new Map(cfg['proxy-groups'].map(group => [group.name, group.proxies]));
    for (const region of regions) {
      assert.equal(groups.has(region), enabled);
      assert.equal(groups.has(region + '-自动选择'), enabled);
    }
    if (enabled) assert.deepEqual(groups.get('英国-自动选择'), [names[0], names[7], names[8]]);
    else assert.deepEqual(groups.get('其他节点-自动选择'), names);
  }
});
test('German grouping preserves distinct endpoints and their dialers without adding a flag', () => {
  const names = ['德国 01', '🇩🇪 德国 01', 'DE 02', 'DEU 03', '法兰克福 04', 'Germany 05', 'Berlin', 'DEUX'];
  const proxies = names.map((name, index) => ({ name, type: 'socks5', server: '192.0.2.1', port: 1080 + index }));
  proxies[2]['dialer-proxy'] = names[0];
  proxies[3]['dialer-proxy'] = names[1];
  for (const options of [{}, { 德国: true }]) {
    const cfg = run({ proxies }, options);
    references(cfg);
    const nodes = cfg.proxies.filter(proxy => proxy.type === 'socks5');
    assert.deepEqual(nodes.map(proxy => proxy.name), names);
    assert.equal(nodes[2]['dialer-proxy'], names[0]);
    assert.equal(nodes[3]['dialer-proxy'], names[1]);
    const groups = new Map(cfg['proxy-groups'].map(group => [group.name, group.proxies]));
    assert.equal(groups.has('德国'), Boolean(options.德国));
    assert.deepEqual(groups.get('德国-自动选择'), options.德国 ? names.slice(0, 6) : undefined);
    assert.deepEqual(groups.get('其他节点-自动选择'), options.德国 ? names.slice(6) : names);
  }
});
test('optional codes respect switches, traffic units and city-only labels', () => {
  const pairs = [['英国', 'GBR 01'], ['法国', 'FRA 02'], ['加拿大', 'CAN 03'], ['马来西亚', 'MY 04']];
  const other = ['London', 'Paris', 'Toronto', 'Kuala Lumpur', 'Seoul', '100 GB', '100GB', '1.5  GB'];
  const names = [...pairs.map(pair => pair[1]), ...other, '100 GB 流量', 'DEU 订阅'];
  const proxies = names.map((name, index) => ({ name, type: 'socks5', server: '192.0.2.1', port: 1080 + index }));
  for (const enabled of [false, true]) {
    const options = Object.fromEntries(pairs.map(([region]) => [region, enabled]));
    const cfg = run({ proxies }, { ...options, 韩国: true });
    references(cfg);
    const groups = new Map(cfg['proxy-groups'].map(group => [group.name, group.proxies]));
    for (const [region, name] of pairs) {
      assert.deepEqual(groups.get(region + '-自动选择'), enabled ? [name] : undefined);
    }
    assert(!groups.has('韩国'));
    const normalized = names.slice(0, -2).map(name => name.replace(/\s+/g, ' '));
    assert.deepEqual(groups.get('其他节点-自动选择'), enabled ? normalized.slice(pairs.length) : normalized);
    assert.deepEqual(cfg.proxies.filter(proxy => proxy.type === 'socks5').map(proxy => proxy.name), normalized);
  }
});
test('aggregated subscriptions suffix regional, rate and home groups without changing routes or resolvers', () => {
  const input = seed();
  input.proxies[0].name = 'US 家宽 0.3x';
  const original = run(input);
  const options = { 合并订阅时区分节点组: true };
  const aggregation = { BettboxContext: { isAggregation: true } };
  assert.deepEqual(run(input, {}, 'A', aggregation), original);
  assert.deepEqual(run(input, options, 'A', { BettboxContext: { isAggregation: false } }), original);
  for (const label of ['A', 'B']) {
    const cfg = run(input, options, ' ' + label + ' ', aggregation);
    references(cfg);
    const group = name => cfg['proxy-groups'].find(item => item.name === name);
    for (const region of ['美国', '家宽节点', '低倍率节点']) {
      const renamed = region + '-' + label;
      assert(!group(region));
      assert.equal(group(renamed).proxies[0], renamed + '-自动选择');
      assert.deepEqual(group(renamed + '-自动选择').proxies, ['🇺🇸 US 家宽 0.3x']);
    }
    assert.equal(group('AI')['default-selected'], '美国-' + label);
    assert.equal(group('Steam')['default-selected'], '默认代理');
    assert.equal(group('负载均衡').strategy, 'sticky-sessions');
    for (const key of ['rules','rule-providers','proxies','dns','hosts','tun']) assert.deepEqual(cfg[key], original[key]);
  }
});
test('AI retains default proxy when US is absent even with other regions enabled', () => {
  const input = {proxies: ['TW 01','SG 02','JP 03'].map((name,index) =>
    ({ name, type: 'socks5', server: '192.0.2.1', port: 1080 + index }))};
  const cfg = run(input);
  references(cfg);
  const ai = cfg['proxy-groups'].find(group => group.name === 'AI');
  assert(!('default-selected' in ai));
  assert.equal(ai.proxies[0], '默认代理');
});
test('new invisible character cleanup preserves distinct targets and their dialer references', () => {
  const names = ['H\u034fK 01','HK 01','U\u034fS 02','JP 03'];
  const proxies = names.map((name, index) => ({name, type:'socks5', server:'192.0.2.1', port:1080+index}));
  proxies[2]['dialer-proxy'] = names[0];
  proxies[3]['dialer-proxy'] = names[1];
  const cfg = run({ proxies });
  references(cfg);
  const nodes = cfg.proxies.filter(proxy => proxy.type === 'socks5');
  assert.deepEqual(nodes.map(node => node.name), ['🇭🇰 H\u034fK 01','🇭🇰 HK 01','🇺🇸 US 02','🇯🇵 JP 03']);
  assert.equal(nodes[2]['dialer-proxy'], nodes[0].name);
  assert.equal(nodes[3]['dialer-proxy'], nodes[1].name);
});
test('Cloudflare is opt-in and uses only the matching group for encrypted DNS', () => {
  for (const options of [{}, { Cloudflare: true }, { Cloudflare: true, 极简国内外分流模式: true }]) {
    const cfg = run(seed(), options);
    references(cfg);
    const enabled = Boolean(options.Cloudflare && !options.极简国内外分流模式);
    assert.equal(cfg['proxy-groups'].some(group => group.name === 'Cloudflare'), enabled);
    assert.equal(cfg.rules.includes('RULE-SET,cloudflare,Cloudflare'), enabled);
    assert.equal('cloudflare' in cfg['rule-providers'], enabled);
    assert.equal('cloudflare_ip' in cfg['rule-providers'], enabled);
    const ipRule = cfg.rules.indexOf('RULE-SET,cloudflare_ip,Cloudflare');
    assert.equal(ipRule >= 0, enabled);
    assert(!('rule-set:cloudflare_ip' in cfg.dns['nameserver-policy']));
    if (enabled) {
      assert.equal(cfg['rule-providers'].cloudflare_ip.behavior, 'ipcidr');
      assert(cfg.rules.indexOf('RULE-SET,cloudflare,Cloudflare') < ipRule);
      assert(cfg.rules.indexOf('RULE-SET,cn_ip,直连') < ipRule);
      assert(cfg.rules.indexOf('RULE-SET,private_ip,直连') < ipRule);
      assert(ipRule < cfg.rules.indexOf('GEOIP,CN,直连'));
    }
    assert.deepEqual(cfg.dns['nameserver-policy']['rule-set:cloudflare'], enabled
      ? ['https://1.1.1.1/dns-query#Cloudflare', 'https://8.8.8.8/dns-query#Cloudflare'] : undefined);
  }
});
test('Emby process rules stay behind personal and domestic rules and honor the switch', () => {
  const processes = ['com.mountains.hills', 'com.hamhub.app', 'com.oumi.utility.media.hub',
    'com.feifeiduck.capyplayer', 'com.attempt.afusekt', 'com.hush.yamby', 'com.railux.mobile',
    'com.yumilo.player', 'HillsLite.exe', 'HillsPlayer.exe'];
  const cfg = run();
  const index = cfg.rules.indexOf('RULE-SET,emby,Emby');
  const start = index - processes.length;
  assert.deepEqual(cfg.rules.slice(start, index), processes.map(name => 'PROCESS-NAME,' + name + ',Emby'));
  for (const rule of ['PROCESS-NAME,WeChat,DIRECT', 'RULE-SET,category-ads,AdBlock', 'RULE-SET,geolocation-cn,直连']) {
    assert(cfg.rules.includes(rule) && cfg.rules.indexOf(rule) < start);
  }
  for (const options of [{ Emby: false }, { 极简国内外分流模式: true }]) {
    const off = run(seed(), options);
    references(off);
    assert(!off.rules.some(rule => rule.endsWith(',Emby')));
  }
});
test('Emby uses its provider without broadly capturing unrelated emby-labelled sites', () => {
  const cfg = run();
  references(cfg);
  assert(cfg.rules.includes('RULE-SET,emby,Emby'));
  assert(cfg['proxy-groups'].some(g => g.name === 'Emby'));
  assert(!cfg.rules.includes('DOMAIN-KEYWORD,emby,Emby'));
  for (const domain of ['mb3admin.com', 'nubebelle.com']) {
    assert(!cfg.rules.includes(`DOMAIN-SUFFIX,${domain},Emby`));
  }
  const disabled = run(seed(), { Emby: false });
  references(disabled);
  assert(!disabled.rules.includes('RULE-SET,emby,Emby'));
});
test('mining routes precede Crypto and catch-all rules in full and minimal modes', () => {
  for (const options of [{}, { 极简国内外分流模式: true }]) {
    const cfg = run(seed(), options);
    references(cfg);
    assert.deepEqual(cfg.rules.slice(0, 2), [
      'DOMAIN-SUFFIX,kryptex.network,DIRECT',
      'PROCESS-NAME,SRBMiner-MULTI.exe,DIRECT',
    ]);
    assert(cfg.dns['fake-ip-filter'].includes('+.kryptex.network'));
    assert.deepEqual(cfg.dns['nameserver-policy']['+.kryptex.network'], cfg.dns['direct-nameserver']);
    assert(!cfg.rules.includes('DOMAIN-SUFFIX,kryptex.com,DIRECT'));
    assert(!cfg.rules.some(rule => rule.startsWith('DST-PORT,7048,')));
  }
});

test('allow-lan stays off and IPv6 stays disabled for TUN in both modes', () => {
  for (const minimal of [false, true]) {
    const cfg = run(seed(), { 极简国内外分流模式: minimal });
    references(cfg);
    assert.equal(cfg['allow-lan'], false);
    assert.equal(cfg.ipv6, false);
    assert.equal(cfg.tun.enable, true);
    assert.equal(cfg.tun['strict-route'], true);
    assert.equal(cfg['find-process-mode'], 'always');
  }
});
test('node names colliding with built-in targets are rejected', () => {
  for (const name of ['DIRECT', 'REJECT']) {
    const input = { proxies: [{ name, type: 'socks5', server: '192.0.2.1', port: 1080 }] };
    assert.throws(() => run(input), /名称冲突/, name);
  }
});
test('blank or self-referential dialer-proxy is removed after normalization', () => {
  const input = {
    proxies: [
      { name: 'HK Blank', type: 'socks5', server: '192.0.2.1', port: 1080, 'dialer-proxy': '   ' },
      { name: 'HK Self', type: 'socks5', server: '192.0.2.2', port: 1080, 'dialer-proxy': 'HK Self' },
    ],
  };
  const cfg = run(input);
  references(cfg);
  const socks = cfg.proxies.filter(p => p.type === 'socks5');
  assert.equal(socks.length, 2);
  for (const p of socks) assert(!('dialer-proxy' in p), p.name);
});
if (process.argv[2]) fs.writeFileSync(process.argv[2], JSON.stringify(run(), null, 2));
console.log(`${count} checks passed`);
