// Railway prohibits proxy/VPN workloads. Stop before loading data or opening sockets.
const railwayRuntime = ['RAILWAY_PROJECT_ID', 'RAILWAY_SERVICE_ID', 'RAILWAY_ENVIRONMENT_ID', 'RAILWAY_ENVIRONMENT_NAME', 'RAILWAY_PUBLIC_DOMAIN', 'RAILWAY_PRIVATE_DOMAIN'].some(key => Boolean(process.env[key]));
if (railwayRuntime) {
  console.error('[iPanel] Startup blocked: Railway prohibits proxy/VPN workloads. Use a host that permits them. https://railway.com/legal/acceptable-use');
  process.exit(1);
}

const http = require('http');
const net = require('net');
const os = require('os');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { WebSocketServer } = require('ws');

// ==========================================
// 1. Global Crash Guards & Configuration
// ==========================================
process.on('uncaughtException', err => console.error('[iPanel] Uncaught:', err));
process.on('unhandledRejection', err => console.error('[iPanel] Unhandled:', err));

const PORT = parseInt(process.env.PORT || '3000', 10);
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'admin1234';
const normPath = (p, def) => {
  const s = (p || def).trim();
  return s.startsWith('/') ? s : '/' + s;
};

const PANEL_PATH = normPath(process.env.PANEL_PATH, '/panel');
const WS_PATH = normPath(process.env.WS_PATH, '/ws');
const HU_PATH = normPath(process.env.HU_PATH, '/hu');
const XHTTP_PATH = normPath(process.env.XHTTP_PATH, '/xhttp');
const PUBLIC_DOMAIN = (process.env.PUBLIC_DOMAIN || '').trim();
const DATA_DIR = process.env.DATA_DIR || '/data';

// ==========================================
// 2. Zero-Dependency Atomic JSON Database
// ==========================================
let dbFile = path.join(DATA_DIR, 'ipanel-db.json');
try {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  fs.accessSync(DATA_DIR, fs.constants.W_OK);
} catch {
  const localDir = path.join(__dirname, 'data');
  fs.mkdirSync(localDir, { recursive: true });
  dbFile = path.join(localDir, 'ipanel-db.json');
  console.warn('[iPanel] /data not writable, using local storage:', dbFile);
}

const DEFAULT_SETTINGS = {
  panel_title: 'iPanel',
  clean_ip: '',
  custom_sni: '',
  port: '443',
  ports: '443',
  tls_enabled: '1',
  fingerprint: 'chrome',
  enable_ws: '1',
  enable_httpupgrade: '0',
  enable_xhttp: '0',
  xhttp_mode: 'auto', // auto | stream-one | packet-up
  fragment_enabled: '0',
  fragment_length: '10-20',
  fragment_interval: '10-20',
  enable_vless: '1',
  enable_trojan: '1',
  active_region_id: 'direct'
};

function sanitizeSettings(settings = {}) {
  return Object.fromEntries(Object.entries(DEFAULT_SETTINGS).map(([key, value]) => [key, settings[key] ?? value]));
}

let store = {
  nextUserId: 1,
  nextRegionId: 1,
  settings: { ...DEFAULT_SETTINGS },
  regions: [
    { id: 'direct', name: 'Direct (سرور Railway)', flag: '🌐', type: 'direct', host: '', port: 0, username: '', password: '' }
  ],
  users: []
};

function loadDb() {
  try {
    if (fs.existsSync(dbFile)) {
      const raw = JSON.parse(fs.readFileSync(dbFile, 'utf8'));
      store.nextUserId = raw.nextUserId || 1;
      store.nextRegionId = raw.nextRegionId || 1;
      store.settings = sanitizeSettings(raw.settings);
      if (!store.settings.ports && store.settings.port) {
        store.settings.ports = store.settings.port;
      }
      store.regions = Array.isArray(raw.regions) && raw.regions.length
        ? raw.regions
        : store.regions;
      if (!store.regions.find(r => r.id === 'direct')) {
        store.regions.unshift({ id: 'direct', name: 'Direct (سرور Railway)', flag: '🌐', type: 'direct', host: '', port: 0, username: '', password: '' });
      }
      store.users = Array.isArray(raw.users) ? raw.users : [];
    }
  } catch (e) {
    console.error('[iPanel] DB load error:', e.message);
  }
}

let saveScheduled = false;
function saveDbNow() {
  try {
    const tmp = dbFile + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(store, null, 2), 'utf8');
    fs.renameSync(tmp, dbFile);
  } catch (e) {
    console.error('[iPanel] DB save error:', e.message);
  }
}

function scheduleSave() {
  if (saveScheduled) return;
  saveScheduled = true;
  setTimeout(() => {
    saveScheduled = false;
    saveDbNow();
  }, 1500);
}

loadDb();

// ==========================================
// 4. Outbound Dialer (Direct / SOCKS5 / HTTP CONNECT)
// ==========================================
function getEffectiveRegion(user) {
  const regionId = (user && user.region_id && user.region_id !== 'global')
    ? user.region_id
    : (store.settings.active_region_id || 'direct');
  return store.regions.find(r => r.id === regionId) || store.regions[0];
}

function connectDirect(host, port) {
  return new Promise((resolve, reject) => {
    const sock = net.createConnection({ host, port }, () => resolve(sock));
    sock.setTimeout(15000, () => sock.destroy(new Error('Direct connect timeout')));
    sock.once('error', reject);
  });
}

function connectViaHttpProxy(proxy, targetHost, targetPort) {
  return new Promise((resolve, reject) => {
    const sock = net.createConnection({ host: proxy.host, port: Number(proxy.port) }, () => {
      let req = `CONNECT ${targetHost}:${targetPort} HTTP/1.1\r\nHost: ${targetHost}:${targetPort}\r\n`;
      if (proxy.username) {
        const auth = Buffer.from(`${proxy.username}:${proxy.password || ''}`).toString('base64');
        req += `Proxy-Authorization: Basic ${auth}\r\n`;
      }
      req += '\r\n';
      sock.write(req);
    });

    let buf = Buffer.alloc(0);
    const onData = chunk => {
      buf = Buffer.concat([buf, chunk]);
      const idx = buf.indexOf('\r\n\r\n');
      if (idx === -1) {
        if (buf.length > 8192) {
          sock.destroy();
          reject(new Error('HTTP proxy response too large'));
        }
        return;
      }
      sock.removeListener('data', onData);
      const header = buf.subarray(0, idx).toString('ascii');
      if (!/^HTTP\/1\.[01]\s+200/.test(header)) {
        sock.destroy();
        return reject(new Error('HTTP proxy rejected: ' + header.split('\r\n')[0]));
      }
      const leftover = buf.subarray(idx + 4);
      if (leftover.length > 0) sock.unshift(leftover);
      sock.setTimeout(0);
      resolve(sock);
    };

    sock.on('data', onData);
    sock.setTimeout(15000, () => sock.destroy(new Error('HTTP proxy timeout')));
    sock.once('error', reject);
  });
}

function connectViaSocks5(proxy, targetHost, targetPort) {
  return new Promise((resolve, reject) => {
    const sock = net.createConnection({ host: proxy.host, port: Number(proxy.port) }, () => {
      const hasAuth = Boolean(proxy.username);
      sock.write(hasAuth ? Buffer.from([0x05, 0x02, 0x00, 0x02]) : Buffer.from([0x05, 0x01, 0x00]));
    });

    let stage = 'greeting';
    let buf = Buffer.alloc(0);

    const fail = msg => {
      sock.destroy();
      reject(new Error(msg));
    };

    const sendConnect = () => {
      stage = 'connect';
      let addrBuf;
      const ipVer = net.isIP(targetHost);
      if (ipVer === 4) {
        addrBuf = Buffer.concat([Buffer.from([0x01]), Buffer.from(targetHost.split('.').map(Number))]);
      } else if (ipVer === 6) {
        // Fallback to domain if IPv6 string is abbreviated
        const h = Buffer.from(targetHost, 'utf8');
        addrBuf = Buffer.concat([Buffer.from([0x03, h.length]), h]);
      } else {
        const h = Buffer.from(targetHost, 'utf8');
        addrBuf = Buffer.concat([Buffer.from([0x03, h.length]), h]);
      }
      const portBuf = Buffer.alloc(2);
      portBuf.writeUInt16BE(targetPort, 0);
      sock.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00]), addrBuf, portBuf]));
    };

    const onData = chunk => {
      buf = Buffer.concat([buf, chunk]);

      if (stage === 'greeting') {
        if (buf.length < 2) return;
        const ver = buf[0], method = buf[1];
        buf = buf.subarray(2);
        if (ver !== 0x05) return fail('SOCKS5 invalid version');
        if (method === 0x00) {
          sendConnect();
        } else if (method === 0x02) {
          stage = 'auth';
          const u = Buffer.from(proxy.username || '', 'utf8');
          const p = Buffer.from(proxy.password || '', 'utf8');
          sock.write(Buffer.concat([Buffer.from([0x01, u.length]), u, Buffer.from([p.length]), p]));
        } else {
          return fail('SOCKS5 unsupported auth method');
        }
      }

      if (stage === 'auth') {
        if (buf.length < 2) return;
        const status = buf[1];
        buf = buf.subarray(2);
        if (status !== 0x00) return fail('SOCKS5 authentication failed');
        sendConnect();
      }

      if (stage === 'connect') {
        if (buf.length < 4) return;
        if (buf[0] !== 0x05 || buf[1] !== 0x00) return fail(`SOCKS5 connect failed (rep=${buf[1]})`);
        const atyp = buf[3];
        let need = 4;
        if (atyp === 1) need += 4 + 2;
        else if (atyp === 4) need += 16 + 2;
        else if (atyp === 3) {
          if (buf.length < 5) return;
          need += 1 + buf[4] + 2;
        } else {
          return fail('SOCKS5 unknown ATYP');
        }
        if (buf.length < need) return;

        const leftover = buf.subarray(need);
        sock.removeListener('data', onData);
        sock.setTimeout(0);
        if (leftover.length > 0) sock.unshift(leftover);
        resolve(sock);
      }
    };

    sock.on('data', onData);
    sock.setTimeout(15000, () => fail('SOCKS5 timeout'));
    sock.once('error', reject);
  });
}

async function dialTarget(user, host, port) {
  const region = getEffectiveRegion(user);
  if (!region || region.type === 'direct' || !region.host) {
    return connectDirect(host, port);
  }
  if (region.type === 'socks5') {
    return connectViaSocks5(region, host, port);
  }
  if (region.type === 'http') {
    return connectViaHttpProxy(region, host, port);
  }
  return connectDirect(host, port);
}

// ==========================================
// 5. Runtime Telemetry & Protocol Parsers
// ==========================================
const activeUserIps = new Map();
let totalActiveConnections = 0;
let sessionTrafficBytes = 0;
const serverStartTime = Date.now();
const SESSION_TOKEN = crypto.createHash('sha256').update(ADMIN_PASSWORD + '_ipanel_ios_v3').digest('hex');

function sha224Hex(str) {
  return crypto.createHash('sha224').update(str).digest('hex');
}

function getClientIp(req) {
  const fwd = req.headers['x-forwarded-for'];
  if (fwd) return String(fwd).split(',')[0].trim();
  return req.socket.remoteAddress || 'unknown';
}

function trackOpen(userId, ip) {
  totalActiveConnections++;
  if (!activeUserIps.has(userId)) activeUserIps.set(userId, new Map());
  const m = activeUserIps.get(userId);
  m.set(ip, (m.get(ip) || 0) + 1);
}

function trackClose(userId, ip) {
  totalActiveConnections = Math.max(0, totalActiveConnections - 1);
  const m = activeUserIps.get(userId);
  if (!m) return;
  const n = (m.get(ip) || 1) - 1;
  if (n <= 0) m.delete(ip); else m.set(ip, n);
  if (m.size === 0) activeUserIps.delete(userId);
}

function getUserOnlineIps(userId) {
  const m = activeUserIps.get(userId);
  return m ? m.size : 0;
}

function addUserTraffic(user, bytes) {
  if (!user || bytes <= 0) return;
  user.used_bytes = (user.used_bytes || 0) + bytes;
  user.last_connected_at = Math.floor(Date.now() / 1000);
  sessionTrafficBytes += bytes;
  scheduleSave();
}

function formatUUID(buf) {
  const hex = buf.toString('hex');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

function tryParseTrojanHeader(buffer) {
  if (buffer.length < 62) return null;
  if (buffer[56] !== 0x0d || buffer[57] !== 0x0a) return null;
  const hashHex = buffer.subarray(0, 56).toString('ascii');
  if (!/^[a-f0-9]{56}$/.test(hashHex)) return null;
  if (buffer[58] !== 1) return { error: 'Trojan TCP only' };

  const atyp = buffer[59];
  let idx = 60, host = '';
  if (atyp === 1) {
    if (buffer.length < idx + 8) return { error: 'Trojan IPv4 truncated' };
    host = Array.from(buffer.subarray(idx, idx + 4)).join('.');
    idx += 4;
  } else if (atyp === 3) {
    const len = buffer[idx++];
    if (buffer.length < idx + len + 4) return { error: 'Trojan domain truncated' };
    host = buffer.subarray(idx, idx + len).toString('utf8');
    idx += len;
  } else if (atyp === 4) {
    if (buffer.length < idx + 20) return { error: 'Trojan IPv6 truncated' };
    const p = [];
    for (let i = 0; i < 16; i += 2) p.push(buffer.readUInt16BE(idx + i).toString(16));
    host = p.join(':');
    idx += 16;
  } else return { error: 'Trojan bad ATYP' };

  const port = buffer.readUInt16BE(idx); idx += 2;
  if (buffer[idx] !== 0x0d || buffer[idx + 1] !== 0x0a) return { error: 'Trojan bad CRLF' };
  idx += 2;
  return { protocol: 'trojan', trojanHash: hashHex, host, port, rawClientData: buffer.subarray(idx) };
}

function parseVlessHeader(buffer) {
  if (buffer.length < 24) return { error: 'VLESS header short' };
  const version = buffer[0];
  const uuid = formatUUID(buffer.subarray(1, 17));
  const optLen = buffer[17];
  const cmdIdx = 18 + optLen;
  if (buffer.length < cmdIdx + 4) return { error: 'VLESS truncated' };
  if (buffer[cmdIdx] !== 1) return { error: 'VLESS TCP only' };

  const port = buffer.readUInt16BE(cmdIdx + 1);
  const atyp = buffer[cmdIdx + 3];
  let idx = cmdIdx + 4, host = '';
  if (atyp === 1) {
    if (buffer.length < idx + 4) return { error: 'VLESS IPv4 truncated' };
    host = Array.from(buffer.subarray(idx, idx + 4)).join('.');
    idx += 4;
  } else if (atyp === 2) {
    const len = buffer[idx++];
    if (buffer.length < idx + len) return { error: 'VLESS domain truncated' };
    host = buffer.subarray(idx, idx + len).toString('utf8');
    idx += len;
  } else if (atyp === 3) {
    if (buffer.length < idx + 16) return { error: 'VLESS IPv6 truncated' };
    const p = [];
    for (let i = 0; i < 16; i += 2) p.push(buffer.readUInt16BE(idx + i).toString(16));
    host = p.join(':');
    idx += 16;
  } else return { error: 'VLESS bad ATYP' };

  return { protocol: 'vless', version, uuid, host, port, rawClientData: buffer.subarray(idx) };
}

function authenticatePayload(chunk, clientIp) {
  let parsed = tryParseTrojanHeader(chunk);
  let user = null;
  if (parsed && !parsed.error) {
    user = store.users.find(u => u.trojan_hash === parsed.trojanHash);
  } else if (!parsed) {
    parsed = parseVlessHeader(chunk);
    if (!parsed.error) {
      user = store.users.find(u => u.uuid === parsed.uuid);
    }
  }
  if (!parsed || parsed.error) return { ok: false, reason: parsed ? parsed.error : 'Invalid protocol' };
  if (!user || !user.enabled) return { ok: false, reason: 'User disabled or not found' };

  const now = Math.floor(Date.now() / 1000);
  if (user.start_on_first_connect && user.expire_days > 0 && user.expire_at === 0) {
    user.expire_at = now + user.expire_days * 86400;
    user.start_on_first_connect = 0;
    scheduleSave();
  }
  if (user.expire_at > 0 && now > user.expire_at) return { ok: false, reason: 'Expired' };
  if (user.limit_bytes > 0 && user.used_bytes >= user.limit_bytes) return { ok: false, reason: 'Quota exceeded' };
  if (user.ip_limit > 0) {
    const m = activeUserIps.get(user.id);
    if (m && !m.has(clientIp) && m.size >= user.ip_limit) return { ok: false, reason: 'IP limit reached' };
  }
  return { ok: true, parsed, user };
}

// ==========================================
// 6. Config & Subscription Builders
// ==========================================
const TLS_PORTS_LIST = ['443', '2053', '2083', '2087', '2096', '8443'];
const NON_TLS_PORTS_LIST = ['80', '8080', '8880', '2052', '2082', '2086', '2095'];
const NON_TLS_PORTS = new Set(NON_TLS_PORTS_LIST);

function getEnabledPorts() {
  const raw = String(store.settings.ports || store.settings.port || '443');
  const parsed = raw
    .split(/[,\s]+/)
    .map(p => p.trim())
    .filter(p => /^\d+$/.test(p) && Number(p) >= 1 && Number(p) <= 65535);
  return parsed.length ? Array.from(new Set(parsed)) : ['443'];
}

function getEffectiveDomain(reqHost) {
  return String(PUBLIC_DOMAIN || process.env.RAILWAY_PUBLIC_DOMAIN || reqHost).replace(/^https?:\/\//, '').replace(/\/.*$/, '');
}

function getEnabledTransports() {
  const s = store.settings;
  const list = [];
  if (s.enable_ws === '1') list.push({ type: 'ws', path: WS_PATH, label: 'WS' });
  if (s.enable_httpupgrade === '1') list.push({ type: 'httpupgrade', path: HU_PATH, label: 'HU' });
  if (s.enable_xhttp === '1') list.push({ type: 'xhttp', path: XHTTP_PATH, label: 'XHTTP' });
  if (!list.length) list.push({ type: 'ws', path: WS_PATH, label: 'WS' });
  return list;
}

function buildUserLinks(user, reqHost) {
  const s = store.settings;
  const domain = getEffectiveDomain(reqHost, user);
  const connectAddr = domain;
  const sni = domain;
  const fp = s.fingerprint || 'chrome';
  const ports = ['443'];
  const transports = getEnabledTransports();
  const region = getEffectiveRegion(user);
  const flag = region ? region.flag : '🌐';

  const links = [];
  const namedLinks = [];
  let vlessLink = '';
  let trojanLink = '';

  for (const port of ports) {
    const useTls = s.tls_enabled === '1' && !NON_TLS_PORTS.has(port);
    const security = useTls ? 'tls' : 'none';
    const tlsParams = useTls ? `&sni=${encodeURIComponent(sni)}&fp=${encodeURIComponent(fp)}` : '';
    const fragParam = (useTls && s.fragment_enabled === '1')
      ? `&fragment=${encodeURIComponent(`${s.fragment_length},${s.fragment_interval},tlshello`)}`
      : '';

    for (const tr of transports) {
      const encodedPath = encodeURIComponent(tr.path);
      const extraMode = tr.type === 'xhttp' ? `&mode=${encodeURIComponent(s.xhttp_mode || 'auto')}` : '';

      if (s.enable_vless === '1') {
        const l = `vless://${user.uuid}@${connectAddr}:${port}?encryption=none&security=${security}${tlsParams}&type=${tr.type}&host=${encodeURIComponent(domain)}&path=${encodedPath}${extraMode}${fragParam}#${encodeURIComponent(`${user.name} [${flag} VLESS-${tr.label}:${port}]`)}`;
        links.push(l);
        namedLinks.push({ label: `VLESS • ${tr.label} • :${port}`, link: l });
        if (!vlessLink) vlessLink = l;
      }
      if (s.enable_trojan === '1') {
        const l = `trojan://${user.trojan_pass}@${connectAddr}:${port}?security=${security}${tlsParams}&type=${tr.type}&host=${encodeURIComponent(domain)}&path=${encodedPath}${extraMode}${fragParam}#${encodeURIComponent(`${user.name} [${flag} Trojan-${tr.label}:${port}]`)}`;
        links.push(l);
        namedLinks.push({ label: `Trojan • ${tr.label} • :${port}`, link: l });
        if (!trojanLink) trojanLink = l;
      }
    }
  }

  const baseProto = 'https';
  const transportSummary = transports.map(t => t.label).join('+');
  const portsSummary = ports.length > 3 ? `${ports.length} پورت` : ports.join(', ');
  return {
    vlessLink,
    trojanLink,
    links,
    namedLinks,
    domain,
    connectAddr,
    sni,
    port: portsSummary,
    ports,
    useTls: s.tls_enabled === '1',
    fp,
    transport: transportSummary,
    tPath: transports[0].path,
    subUrl: `${baseProto}://${domain}/sub/${user.sub_token}`,
    clashUrl: `${baseProto}://${domain}/sub/${user.sub_token}?format=clash`,
    statusUrl: `${baseProto}://${domain}/status/${user.sub_token}`
  };
}

function buildClashYaml(user, reqHost) {
  const b = buildUserLinks(user, reqHost);
  const proxies = [];
  const names = [];
  const transports = getEnabledTransports();
  const wsPath = transports[0].path;

  for (const port of b.ports) {
    const useTls = store.settings.tls_enabled === '1' && !NON_TLS_PORTS.has(port);
    if (store.settings.enable_vless === '1') {
      const n = `${user.name} VLESS :${port}`;
      names.push(n);
      proxies.push(`  - name: "${n}"
    type: vless
    server: ${b.connectAddr}
    port: ${port}
    uuid: ${user.uuid}
    tls: ${useTls}
    udp: false
    servername: ${b.sni}
    client-fingerprint: ${b.fp}
    network: ws
    ws-opts:
      path: "${wsPath}"
      headers:
        Host: ${b.domain}`);
    }
    if (store.settings.enable_trojan === '1') {
      const n = `${user.name} Trojan :${port}`;
      names.push(n);
      proxies.push(`  - name: "${n}"
    type: trojan
    server: ${b.connectAddr}
    port: ${port}
    password: "${user.trojan_pass}"
    udp: false
    sni: ${b.sni}
    client-fingerprint: ${b.fp}
    network: ws
    ws-opts:
      path: "${wsPath}"
      headers:
        Host: ${b.domain}`);
    }
  }

  return `port: 7890
socks-port: 7891
allow-lan: false
mode: rule
proxies:
${proxies.join('\n')}
proxy-groups:
  - name: "🚀 Proxy"
    type: select
    proxies:
${names.map(x => `      - "${x}"`).join('\n')}
      - DIRECT
rules:
  - GEOIP,IR,DIRECT
  - MATCH,🚀 Proxy
`;
}

// ==========================================
// 7. XHTTP (SplitHTTP) Session Store
// ==========================================
const xhttpSessions = new Map(); // sid -> { remote, user, ip, initialized, res, queue, nextSeq, pendingSeqs, timer }

function cleanupXhttpSession(sid) {
  const sess = xhttpSessions.get(sid);
  if (!sess) return;
  xhttpSessions.delete(sid);
  clearTimeout(sess.timer);
  if (sess.user) trackClose(sess.user.id, sess.ip);
  if (sess.remote && !sess.remote.destroyed) sess.remote.destroy();
  if (sess.res && !sess.res.writableEnded) {
    try { sess.res.end(); } catch {}
  }
}

async function handleXhttpPacket(sess, sid, chunk) {
  if (!sess.initialized) {
    sess.initialized = true;
    const auth = authenticatePayload(chunk, sess.ip);
    if (!auth.ok) {
      cleanupXhttpSession(sid);
      return false;
    }
    sess.user = auth.user;
    sess.parsed = auth.parsed;
    trackOpen(auth.user.id, sess.ip);

    try {
      const remote = await dialTarget(auth.user, auth.parsed.host, auth.parsed.port);
      sess.remote = remote;
      let vlessRespSent = auth.parsed.protocol !== 'vless';

      if (auth.parsed.rawClientData && auth.parsed.rawClientData.length > 0) {
        addUserTraffic(auth.user, auth.parsed.rawClientData.length);
        remote.write(auth.parsed.rawClientData);
      }

      // Flush queued packets
      while (sess.queue.length > 0) {
        const q = sess.queue.shift();
        addUserTraffic(auth.user, q.length);
        remote.write(q);
      }

      remote.on('data', data => {
        if (!sess.res || sess.res.writableEnded) return;
        addUserTraffic(auth.user, data.length);
        if (!vlessRespSent) {
          vlessRespSent = true;
          sess.res.write(Buffer.concat([Buffer.from([auth.parsed.version, 0]), data]));
        } else {
          sess.res.write(data);
        }
      });

      remote.on('error', () => cleanupXhttpSession(sid));
      remote.on('close', () => cleanupXhttpSession(sid));
      return true;
    } catch {
      cleanupXhttpSession(sid);
      return false;
    }
  } else {
    if (sess.remote && !sess.remote.destroyed) {
      addUserTraffic(sess.user, chunk.length);
      sess.remote.write(chunk);
    } else {
      sess.queue.push(chunk);
    }
    return true;
  }
}

// ==========================================
// 8. HTTP Helpers & Static Cache
// ==========================================
function isAuthorized(req) {
  return (req.headers['authorization'] || '') === `Bearer ${SESSION_TOKEN}`;
}

function sendJson(res, status, data) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(data));
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let data = '';
    req.on('data', c => {
      data += c;
      if (data.length > 5e6) req.destroy();
    });
    req.on('end', () => {
      try { resolve(data ? JSON.parse(data) : {}); } catch (e) { reject(e); }
    });
  });
}

const INDEX_HTML = fs.readFileSync(path.join(__dirname, 'public', 'index.html'), 'utf8');
const STATUS_HTML = fs.readFileSync(path.join(__dirname, 'public', 'status.html'), 'utf8');

// ==========================================
// 9. HTTP Server (Panel + APIs + XHTTP)
// ==========================================
const server = http.createServer(async (req, res) => {
  try {
    const reqHost = req.headers.host || 'localhost';
    const url = new URL(req.url || '/', `http://${reqHost}`);

    // --- XHTTP / SplitHTTP Endpoint ---
    if (url.pathname === XHTTP_PATH || url.pathname.startsWith(XHTTP_PATH + '/')) {
      const clientIp = getClientIp(req);
      const subPath = url.pathname.slice(XHTTP_PATH.length).replace(/^\/+/, '');
      const parts = subPath ? subPath.split('/') : [];

      // Mode 1: stream-one (single full-duplex POST /xhttp)
      if (req.method === 'POST' && parts.length === 0) {
        const sid = 's1_' + crypto.randomBytes(8).toString('hex');
        res.writeHead(200, {
          'Content-Type': 'application/octet-stream',
          'Cache-Control': 'no-store',
          'X-Accel-Buffering': 'no'
        });
        res.flushHeaders();

        const sess = {
          remote: null, user: null, ip: clientIp, initialized: false, res, queue: [],
          timer: setTimeout(() => cleanupXhttpSession(sid), 3600000)
        };
        xhttpSessions.set(sid, sess);

        req.on('data', chunk => {
          handleXhttpPacket(sess, sid, chunk);
        });
        req.on('close', () => cleanupXhttpSession(sid));
        res.on('close', () => cleanupXhttpSession(sid));
        return;
      }

      // Mode 2: packet-up downlink (GET /xhttp/<sid>)
      if (req.method === 'GET' && parts.length === 1) {
        const sid = parts[0];
        res.writeHead(200, {
          'Content-Type': 'application/octet-stream',
          'Cache-Control': 'no-store',
          'X-Accel-Buffering': 'no'
        });
        res.flushHeaders();

        let sess = xhttpSessions.get(sid);
        if (!sess) {
          sess = {
            remote: null, user: null, ip: clientIp, initialized: false, res, queue: [],
            nextSeq: 0, pendingSeqs: new Map(),
            timer: setTimeout(() => cleanupXhttpSession(sid), 3600000)
          };
          xhttpSessions.set(sid, sess);
        } else {
          sess.res = res;
        }
        res.on('close', () => cleanupXhttpSession(sid));
        return;
      }

      // Mode 2: packet-up uplink (POST /xhttp/<sid>/<seq>)
      if (req.method === 'POST' && parts.length >= 2) {
        const sid = parts[0];
        const seq = parseInt(parts[1], 10);
        const chunks = [];
        req.on('data', c => chunks.push(c));
        req.on('end', async () => {
          const payload = Buffer.concat(chunks);
          let sess = xhttpSessions.get(sid);
          if (!sess) {
            sess = {
              remote: null, user: null, ip: clientIp, initialized: false, res: null, queue: [],
              nextSeq: 0, pendingSeqs: new Map(),
              timer: setTimeout(() => cleanupXhttpSession(sid), 3600000)
            };
            xhttpSessions.set(sid, sess);
          }

          if (!Number.isNaN(seq)) {
            sess.pendingSeqs.set(seq, payload);
            while (sess.pendingSeqs.has(sess.nextSeq)) {
              const p = sess.pendingSeqs.get(sess.nextSeq);
              sess.pendingSeqs.delete(sess.nextSeq);
              sess.nextSeq++;
              await handleXhttpPacket(sess, sid, p);
            }
          } else {
            await handleXhttpPacket(sess, sid, payload);
          }

          res.writeHead(200);
          res.end();
        });
        return;
      }

      res.writeHead(200);
      return res.end('OK');
    }

    // Healthcheck
    if (url.pathname === '/health') {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      return res.end('OK');
    }

    if (url.pathname === '/api/ping') {
      return sendJson(res, 200, { pong: Date.now() });
    }

    // Subscription Endpoint
    if (url.pathname.startsWith('/sub/')) {
      const tok = url.pathname.slice(5).trim();
      const user = store.users.find(u => u.sub_token === tok);
      if (!user) {
        res.writeHead(404);
        return res.end('Not found');
      }
      const userInfo = `upload=0; download=${user.used_bytes || 0}; total=${user.limit_bytes || 0}; expire=${user.expire_at || 0}`;
      const titleB64 = Buffer.from(store.settings.panel_title || 'iPanel').toString('base64');
      const format = url.searchParams.get('format') || '';

      if (format === 'clash' || format === 'yaml') {
        const yaml = buildClashYaml(user, reqHost);
        res.writeHead(200, {
          'Content-Type': 'text/yaml; charset=utf-8',
          'Content-Disposition': `attachment; filename="${encodeURIComponent(user.name)}.yaml"`,
          'Subscription-Userinfo': userInfo,
          'Profile-Title': `base64:${titleB64}`
        });
        return res.end(yaml);
      }

      const built = buildUserLinks(user, reqHost);
      const b64 = Buffer.from(built.links.join('\n'), 'utf8').toString('base64');
      res.writeHead(200, {
        'Content-Type': 'text/plain; charset=utf-8',
        'Subscription-Userinfo': userInfo,
        'Profile-Title': `base64:${titleB64}`
      });
      return res.end(b64);
    }

    // User Status API
    if (url.pathname.startsWith('/api/status/')) {
      const tok = url.pathname.slice(12).trim();
      const user = store.users.find(u => u.sub_token === tok);
      if (!user) return sendJson(res, 404, { error: 'Not found' });
      const b = buildUserLinks(user, reqHost);
      const reg = getEffectiveRegion(user);
      return sendJson(res, 200, {
        panelTitle: store.settings.panel_title,
        name: user.name,
        enabled: Boolean(user.enabled),
        usedBytes: user.used_bytes || 0,
        limitBytes: user.limit_bytes || 0,
        expireAt: user.expire_at || 0,
        expireDays: user.expire_days || 0,
        startOnFirstConnect: Boolean(user.start_on_first_connect),
        regionName: reg ? `${reg.flag} ${reg.name}` : '🌐 Direct',
        transport: b.transport,
        port: b.port,
        subUrl: b.subUrl,
        clashUrl: b.clashUrl
      });
    }

    if (url.pathname.startsWith('/status/')) {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(STATUS_HTML);
    }

    // Login
    if (url.pathname === '/api/login' && req.method === 'POST') {
      const body = await readJsonBody(req);
      if (body.password === ADMIN_PASSWORD) {
        return sendJson(res, 200, { token: SESSION_TOKEN });
      }
      return sendJson(res, 401, { error: 'رمز عبور نادرست است' });
    }

    // Protected Admin APIs
    if (url.pathname.startsWith('/api/')) {
      if (!isAuthorized(req)) return sendJson(res, 401, { error: 'Unauthorized' });

      // Stats
      if (url.pathname === '/api/stats' && req.method === 'GET') {
        const mem = process.memoryUsage();
        const activeRegion = store.regions.find(r => r.id === store.settings.active_region_id) || store.regions[0];
        return sendJson(res, 200, {
          totalUsers: store.users.length,
          activeUsers: store.users.filter(u => u.enabled).length,
          onlineUsers: activeUserIps.size,
          activeConnections: totalActiveConnections,
          totalTrafficBytes: store.users.reduce((a, u) => a + (u.used_bytes || 0), 0),
          sessionTrafficBytes,
          uptimeSec: Math.floor((Date.now() - serverStartTime) / 1000),
          ramUsedMb: Math.round(mem.rss / 1024 / 1024),
          nodeVersion: process.version,
          domain: getEffectiveDomain(reqHost),
          transport: getEnabledTransports().map(t => t.label).join(' + '),
          port: getEnabledPorts().length > 3 ? `${getEnabledPorts().length} پورت` : getEnabledPorts().join(', '),
          wsPath: WS_PATH,
          huPath: HU_PATH,
          xhttpPath: XHTTP_PATH,
          activeRegion: activeRegion ? `${activeRegion.flag} ${activeRegion.name}` : '🌐 Direct',
        });
      }

      // Users List
      if (url.pathname === '/api/users' && req.method === 'GET') {
        const users = store.users.map(u => {
          const b = buildUserLinks(u, reqHost);
          const reg = getEffectiveRegion(u);
          return {
            ...u,
            onlineIps: getUserOnlineIps(u.id),
            effectiveRegionLabel: reg ? `${reg.flag} ${reg.name}` : '🌐 Direct',
            vlessLink: b.vlessLink,
            trojanLink: b.trojanLink,
            namedLinks: b.namedLinks,
            subUrl: b.subUrl,
            clashUrl: b.clashUrl,
            statusUrl: b.statusUrl
          };
        }).reverse();
        return sendJson(res, 200, { users });
      }

      // Create User
      if (url.pathname === '/api/users' && req.method === 'POST') {
        const body = await readJsonBody(req);
        const trojanPass = crypto.randomBytes(12).toString('hex');
        const expireDays = Math.max(0, Math.floor(Number(body.days || 0)));
        const startOnFirst = body.startOnFirstConnect ? 1 : 0;
        const expireAt = (!startOnFirst && expireDays > 0) ? Math.floor(Date.now() / 1000) + expireDays * 86400 : 0;

        const u = {
          id: store.nextUserId++,
          name: String(body.name || 'User').trim().slice(0, 48),
          uuid: crypto.randomUUID(),
          trojan_pass: trojanPass,
          trojan_hash: sha224Hex(trojanPass),
          sub_token: crypto.randomBytes(10).toString('hex'),
          limit_bytes: Math.round(Math.max(0, Number(body.limitGb || 0)) * 1024 * 1024 * 1024),
          used_bytes: 0,
          expire_days: expireDays,
          expire_at: expireAt,
          start_on_first_connect: startOnFirst,
          ip_limit: Math.max(0, Math.floor(Number(body.ipLimit || 0))),
          region_id: body.regionId || 'global',
          enabled: 1,
          note: String(body.note || '').trim().slice(0, 200),
          last_connected_at: 0,
          created_at: Math.floor(Date.now() / 1000)
        };
        store.users.push(u);
        saveDbNow();
        return sendJson(res, 201, { ok: true, id: u.id });
      }

      // Update / Delete User
      const uMatch = url.pathname.match(/^\/api\/users\/(\d+)$/);
      if (uMatch && req.method === 'PUT') {
        const id = Number(uMatch[1]);
        const u = store.users.find(x => x.id === id);
        if (!u) return sendJson(res, 404, { error: 'Not found' });
        const body = await readJsonBody(req);
        if (body.name) u.name = String(body.name).trim().slice(0, 48);
        if (body.limitGb !== undefined) u.limit_bytes = Math.round(Math.max(0, Number(body.limitGb || 0)) * 1024 * 1024 * 1024);
        if (body.ipLimit !== undefined) u.ip_limit = Math.max(0, Math.floor(Number(body.ipLimit || 0)));
        if (body.note !== undefined) u.note = String(body.note).trim().slice(0, 200);
        if (body.regionId !== undefined) u.region_id = body.regionId || 'global';
        if (body.days !== undefined) {
          u.expire_days = Math.max(0, Math.floor(Number(body.days || 0)));
          u.start_on_first_connect = body.startOnFirstConnect ? 1 : 0;
          u.expire_at = (!u.start_on_first_connect && u.expire_days > 0) ? Math.floor(Date.now() / 1000) + u.expire_days * 86400 : 0;
        }
        saveDbNow();
        return sendJson(res, 200, { ok: true });
      }

      if (uMatch && req.method === 'DELETE') {
        const id = Number(uMatch[1]);
        store.users = store.users.filter(x => x.id !== id);
        saveDbNow();
        return sendJson(res, 200, { ok: true });
      }

      const toggleMatch = url.pathname.match(/^\/api\/users\/(\d+)\/toggle$/);
      if (toggleMatch && req.method === 'POST') {
        const u = store.users.find(x => x.id === Number(toggleMatch[1]));
        if (u) { u.enabled = u.enabled ? 0 : 1; saveDbNow(); }
        return sendJson(res, 200, { ok: true });
      }

      const resetMatch = url.pathname.match(/^\/api\/users\/(\d+)\/reset$/);
      if (resetMatch && req.method === 'POST') {
        const u = store.users.find(x => x.id === Number(resetMatch[1]));
        if (u) { u.used_bytes = 0; saveDbNow(); }
        return sendJson(res, 200, { ok: true });
      }

      // --- Regions / Proxy Routing APIs ---
      if (url.pathname === '/api/regions' && req.method === 'GET') {
        return sendJson(res, 200, {
          regions: store.regions,
          activeRegionId: store.settings.active_region_id || 'direct'
        });
      }

      if (url.pathname === '/api/regions' && req.method === 'POST') {
        const body = await readJsonBody(req);
        const r = {
          id: 'reg_' + (store.nextRegionId++),
          name: String(body.name || 'Proxy').trim().slice(0, 40),
          flag: String(body.flag || '🌍').trim().slice(0, 8),
          type: body.type === 'http' ? 'http' : 'socks5',
          host: String(body.host || '').trim(),
          port: parseInt(body.port || '1080', 10),
          username: String(body.username || '').trim(),
          password: String(body.password || '').trim()
        };
        if (!r.host || !r.port) return sendJson(res, 400, { error: 'آدرس و پورت پروکسی الزامی است' });
        store.regions.push(r);
        saveDbNow();
        return sendJson(res, 201, { ok: true, region: r });
      }

      if (url.pathname === '/api/regions/select' && req.method === 'POST') {
        const body = await readJsonBody(req);
        const found = store.regions.find(r => r.id === body.id);
        if (!found) return sendJson(res, 404, { error: 'ریجن یافت نشد' });
        store.settings.active_region_id = found.id;
        saveDbNow();
        return sendJson(res, 200, { ok: true, activeRegionId: found.id });
      }

      const regTestMatch = url.pathname.match(/^\/api\/regions\/([^/]+)\/test$/);
      if (regTestMatch && req.method === 'POST') {
        const r = store.regions.find(x => x.id === regTestMatch[1]);
        if (!r) return sendJson(res, 404, { error: 'Not found' });
        const t0 = Date.now();
        try {
          const fakeUser = { region_id: r.id };
          const sock = await dialTarget(fakeUser, '1.1.1.1', 80);
          sock.destroy();
          return sendJson(res, 200, { ok: true, latencyMs: Date.now() - t0 });
        } catch (e) {
          return sendJson(res, 200, { ok: false, error: e.message });
        }
      }

      const regDelMatch = url.pathname.match(/^\/api\/regions\/([^/]+)$/);
      if (regDelMatch && req.method === 'DELETE') {
        const id = regDelMatch[1];
        if (id === 'direct') return sendJson(res, 400, { error: 'ریجن Direct قابل حذف نیست' });
        store.regions = store.regions.filter(r => r.id !== id);
        if (store.settings.active_region_id === id) store.settings.active_region_id = 'direct';
        store.users.forEach(u => { if (u.region_id === id) u.region_id = 'global'; });
        saveDbNow();
        return sendJson(res, 200, { ok: true });
      }

      // --- Settings APIs ---
      if (url.pathname === '/api/settings' && req.method === 'GET') {
        return sendJson(res, 200, { settings: store.settings });
      }

      if (url.pathname === '/api/settings' && req.method === 'POST') {
        const body = await readJsonBody(req);
        for (const [k, v] of Object.entries(body)) {
          if (k in DEFAULT_SETTINGS) store.settings[k] = String(v ?? '');
        }
        saveDbNow();

        return sendJson(res, 200, { ok: true, settings: store.settings });
      }

      // Backup & Restore
      if (url.pathname === '/api/backup' && req.method === 'GET') {
        res.writeHead(200, {
          'Content-Type': 'application/json; charset=utf-8',
          'Content-Disposition': `attachment; filename="ipanel-v3-backup-${Date.now()}.json"`
        });
        return res.end(JSON.stringify(store, null, 2));
      }

      if (url.pathname === '/api/restore' && req.method === 'POST') {
        const body = await readJsonBody(req);
        if (!Array.isArray(body.users)) return sendJson(res, 400, { error: 'فایل بکاپ نامعتبر است' });
        store = {
          nextUserId: body.nextUserId || body.users.length + 1,
          nextRegionId: body.nextRegionId || 1,
          settings: sanitizeSettings(body.settings),
          regions: Array.isArray(body.regions) && body.regions.length ? body.regions : store.regions,
          users: body.users
        };
        saveDbNow();
        return sendJson(res, 200, { ok: true });
      }

      return sendJson(res, 404, { error: 'Not found' });
    }

    // Admin Panel UI
    if (url.pathname === PANEL_PATH || url.pathname === PANEL_PATH + '/') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(INDEX_HTML);
    }

    // Camouflage Root
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end('<!doctype html><html><head><title>200 OK</title></head><body style="font-family:sans-serif;text-align:center;padding-top:15vh;color:#666"><h1>200 OK</h1><p>Service is operational.</p></body></html>');
  } catch (err) {
    console.error('[iPanel] HTTP error:', err);
    if (!res.headersSent) {
      res.writeHead(500, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Internal error' }));
    }
  }
});

// ==========================================
// 10. Upgrade Handler: WebSocket (/ws) + HTTPUpgrade (/hu)
// ==========================================
const wss = new WebSocketServer({ noServer: true });

server.on('upgrade', (req, socket, head) => {
  try {
    const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);

    // Transport A: Standard WebSocket (/ws)
    if (url.pathname === WS_PATH) {
      wss.handleUpgrade(req, socket, head, ws => wss.emit('connection', ws, req));
      return;
    }

    // Transport B: Xray HTTPUpgrade (/hu) — Raw TCP after 101 Switching Protocols
    if (url.pathname === HU_PATH) {
      const clientIp = getClientIp(req);
      socket.write(
        'HTTP/1.1 101 Switching Protocols\r\n' +
        'Connection: Upgrade\r\n' +
        'Upgrade: websocket\r\n\r\n'
      );

      let remote = null;
      let activeUser = null;
      let initialized = false;
      let cleaned = false;

      const cleanup = () => {
        if (cleaned) return;
        cleaned = true;
        if (activeUser) trackClose(activeUser.id, clientIp);
        if (remote && !remote.destroyed) remote.destroy();
        if (!socket.destroyed) socket.destroy();
      };

      const onClientChunk = async chunk => {
        if (initialized) {
          if (remote && !remote.destroyed) {
            addUserTraffic(activeUser, chunk.length);
            remote.write(chunk);
          }
          return;
        }
        initialized = true;
        const auth = authenticatePayload(chunk, clientIp);
        if (!auth.ok) return cleanup();

        activeUser = auth.user;
        trackOpen(activeUser.id, clientIp);

        try {
          remote = await dialTarget(activeUser, auth.parsed.host, auth.parsed.port);
          let vlessRespSent = auth.parsed.protocol !== 'vless';

          if (auth.parsed.rawClientData && auth.parsed.rawClientData.length > 0) {
            addUserTraffic(activeUser, auth.parsed.rawClientData.length);
            remote.write(auth.parsed.rawClientData);
          }

          remote.on('data', data => {
            if (socket.destroyed) return;
            addUserTraffic(activeUser, data.length);
            if (!vlessRespSent) {
              vlessRespSent = true;
              socket.write(Buffer.concat([Buffer.from([auth.parsed.version, 0]), data]));
            } else {
              socket.write(data);
            }
          });
          remote.on('error', cleanup);
          remote.on('close', cleanup);
        } catch {
          cleanup();
        }
      };

      socket.on('data', onClientChunk);
      socket.on('close', cleanup);
      socket.on('error', cleanup);

      if (head && head.length > 0) onClientChunk(head);
      return;
    }

    socket.destroy();
  } catch {
    socket.destroy();
  }
});

// WebSocket Connection Handler
wss.on('connection', (ws, req) => {
  const clientIp = getClientIp(req);
  let remote = null;
  let activeUser = null;
  let initialized = false;
  let cleaned = false;

  const cleanup = () => {
    if (cleaned) return;
    cleaned = true;
    if (activeUser) trackClose(activeUser.id, clientIp);
    if (remote && !remote.destroyed) remote.destroy();
  };

  ws.on('message', async msg => {
    const chunk = Buffer.isBuffer(msg) ? msg : Buffer.from(msg);
    if (initialized) {
      if (remote && !remote.destroyed) {
        addUserTraffic(activeUser, chunk.length);
        remote.write(chunk);
      }
      return;
    }
    initialized = true;
    const auth = authenticatePayload(chunk, clientIp);
    if (!auth.ok) {
      ws.close(1008, auth.reason);
      return;
    }
    activeUser = auth.user;
    trackOpen(activeUser.id, clientIp);

    try {
      remote = await dialTarget(activeUser, auth.parsed.host, auth.parsed.port);
      let vlessRespSent = auth.parsed.protocol !== 'vless';

      if (auth.parsed.rawClientData && auth.parsed.rawClientData.length > 0) {
        addUserTraffic(activeUser, auth.parsed.rawClientData.length);
        remote.write(auth.parsed.rawClientData);
      }

      remote.on('data', data => {
        if (ws.readyState !== ws.OPEN) return;
        addUserTraffic(activeUser, data.length);
        if (!vlessRespSent) {
          vlessRespSent = true;
          ws.send(Buffer.concat([Buffer.from([auth.parsed.version, 0]), data]));
        } else {
          ws.send(data);
        }
      });

      remote.on('error', () => ws.close());
      remote.on('close', () => ws.close());
    } catch {
      ws.close(1011, 'Dial failed');
    }
  });

  ws.on('close', cleanup);
  ws.on('error', cleanup);
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`[iPanel v7] Running on 0.0.0.0:${PORT} | Panel: ${PANEL_PATH} | WS: ${WS_PATH} | HU: ${HU_PATH} | XHTTP: ${XHTTP_PATH}`);
});
