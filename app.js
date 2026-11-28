#!/usr/bin/env node

const os = require('os');
const http = require('http');
const fs = require('fs');
const axios = require('axios');
const net = require('net');
const path = require('path');
const crypto = require('crypto');
const { Buffer } = require('buffer');
const { exec, execSync } = require('child_process');
const { WebSocket, createWebSocketStream } = require('ws');
const { Duplex } = require('stream');
const UUID = process.env.UUID || 'b03f4127-f816-420b-99cc-498601fa2c62'; // UUID，运行哪吒请修改
const NEZHA_SERVER = process.env.NEZHA_SERVER   || '';         // 哪吒面板地址，v1形式：nz.serv00.net:8008
const NEZHA_PORT = process.env.NEZHA_PORT || '';               // v1哪吒请留空，v0 agent端口
const NEZHA_KEY = process.env.NEZHA_KEY || '';                 // v1的NZ_                
const DOMAIN = process.env.DOMAIN || 'XXXXX.codered.cloud';    // 填写项目域名或已反代的域名，不带前缀，建议填已反代的域名
const AUTO_ACCESS = process.env.AUTO_ACCESS || false;      // 是否开启自动访问保活,false为关闭,true为开启,需同时填写DOMAIN变量
const WSPATH = process.env.WSPATH || UUID.slice(0, 8);     // 节点路径，默认获取uuid前8位
const HUPATH = process.env.HUPATH || (WSPATH + '-hu');     // HTTPUpgrade 路径（VLESS/Trojan）
const SSPATH = process.env.SSPATH || (WSPATH + '-ss');     // SS-AEAD 路径（aes-128-gcm over WS）
const XHPATH = process.env.XHPATH || (WSPATH + '-xh');     // XHTTP 路径（VLESS，mode auto，H2/H3 共用）
const SUB_PATH = process.env.SUB_PATH || 'sub';            // 获取节点的订阅路径
const NAME = process.env.NAME || '';                       // 节点名称
function intEnv(name, def) { const v = parseInt(process.env[name], 10); return Number.isFinite(v) && v > 0 ? v : def; }
const PORT = intEnv('PORT', intEnv('SERVER_PORT', 3000));  // 部分平台用 SERVER_PORT 注入监听端口，PORT 优先

let uuid = UUID.replace(/-/g, ""), CurrentDomain = DOMAIN, Tls = 'tls', CurrentPort = 443, ISP = '';
// SS-AEAD 密码：与 nodejs-argo 同款派生，base64(sha256('ss-key:' + UUID) 前 16 字节)
const SS_PASSWORD = Buffer.from(crypto.createHash('sha256').update('ss-key:' + UUID).digest().slice(0, 16)).toString('base64');
const DNS_SERVERS = ['8.8.4.4', '1.1.1.1'];
const BLOCKED_DOMAINS = [
  'speedtest.net', 'fast.com', 'speedtest.cn', 'speed.cloudflare.com', 'speedof.me',
   'testmy.net', 'bandwidth.place', 'speed.io', 'librespeed.org', 'speedcheck.org'
];

// block speedtest domains
function isBlockedDomain(host) {
  if (!host) return false;
  const hostLower = host.toLowerCase();
  return BLOCKED_DOMAINS.some(blocked => {
    return hostLower === blocked || hostLower.endsWith('.' + blocked);
  });
}

async function getisp() {
  try {
    const res = await axios.get('https://api.ip.sb/geoip', { headers: { 'User-Agent': 'Mozilla/5.0', timeout: 3000 }});
    const data = res.data;
    ISP = `${data.country_code}-${data.isp}`.replace(/ /g, '_');
  } catch (e) {
    try {
      const res2 = await axios.get('http://ip-api.com/json', { headers: { 'User-Agent': 'Mozilla/5.0', timeout: 3000 }});
      const data2 = res2.data;
      ISP = `${data2.countryCode}-${data2.org}`.replace(/ /g, '_');
    } catch (e2) {
      ISP = 'Unknown';
    }
  }
}

async function getip() {
  if (!DOMAIN || DOMAIN === 'your-domain.com') {
      try {
          const res = await axios.get('https://api-ipv4.ip.sb/ip', { timeout: 5000 });
          const ip = res.data.trim();
          CurrentDomain = ip, Tls = 'none', CurrentPort = PORT;
      } catch (e) {
          console.error('Failed to get IP', e.message);
          CurrentDomain = 'change-your-domain.com', Tls = 'tls', CurrentPort = 443;
      }
  } else {
      CurrentDomain = DOMAIN, Tls = 'tls', CurrentPort = 443;
  }
}

// http route
const httpServer = http.createServer(async (req, res) => {
  const pathname0 = (req.url || '').split('?')[0];
  if (pathname0 === `/${XHPATH}` || pathname0.startsWith(`/${XHPATH}/`)) { handleXhttp(req, res); return; }
  if (req.url === '/') {
    const filePath = path.join(__dirname, 'index.html');
    fs.readFile(filePath, 'utf8', (err, content) => {
      if (err) {
        res.writeHead(200, { 'Content-Type': 'text/html' });
        res.end('Hello world!');
        return;
      }
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end(content);
    });
    return;
  } else if (req.url === `/${SUB_PATH}`) {
    await getisp();await getip();
    const namePart = NAME ? `${NAME}-${ISP}` : ISP;
    const tlsParam = Tls === 'tls' ? 'tls' : 'none';
    const ssTlsParam = Tls === 'tls' ? 'tls;' : '';
    const vlsURL = `vless://${UUID}@${CurrentDomain}:${CurrentPort}?encryption=none&security=${tlsParam}&sni=${CurrentDomain}&fp=chrome&type=ws&host=${CurrentDomain}&path=%2F${WSPATH}#${namePart}`;
    const troURL = `trojan://${UUID}@${CurrentDomain}:${CurrentPort}?security=${tlsParam}&sni=${CurrentDomain}&fp=chrome&type=ws&host=${CurrentDomain}&path=%2F${WSPATH}#${namePart}`;
    const ssMethodPassword = Buffer.from(`none:${UUID}`).toString('base64');
    const ssURL = `ss://${ssMethodPassword}@${CurrentDomain}:${CurrentPort}?plugin=v2ray-plugin;mode%3Dwebsocket;host%3D${CurrentDomain};path%3D%2F${WSPATH};${ssTlsParam}sni%3D${CurrentDomain};skip-cert-verify%3Dtrue;mux%3D0#${namePart}`;
    const vlsHuURL = `vless://${UUID}@${CurrentDomain}:${CurrentPort}?encryption=none&security=${tlsParam}&sni=${CurrentDomain}&fp=chrome&type=httpupgrade&host=${CurrentDomain}&path=%2F${HUPATH}#${namePart}-HTTPUpgrade`;
    const troHuURL = `trojan://${UUID}@${CurrentDomain}:${CurrentPort}?security=${tlsParam}&sni=${CurrentDomain}&fp=chrome&type=httpupgrade&host=${CurrentDomain}&path=%2F${HUPATH}#${namePart}-HTTPUpgrade`;
    const vlsXhH2URL = `vless://${UUID}@${CurrentDomain}:${CurrentPort}?encryption=none&security=${tlsParam}&sni=${CurrentDomain}&fp=chrome&type=xhttp&host=${CurrentDomain}&path=%2F${XHPATH}&mode=auto&alpn=h2#${namePart}-XHTTP-H2`;
    const vlsXhH3URL = `vless://${UUID}@${CurrentDomain}:${CurrentPort}?encryption=none&security=${tlsParam}&sni=${CurrentDomain}&fp=chrome&type=xhttp&host=${CurrentDomain}&path=%2F${XHPATH}&mode=auto&alpn=h3#${namePart}-XHTTP-H3`;
    const ssAeadUserinfo = Buffer.from(`aes-128-gcm:${SS_PASSWORD}`).toString('base64');
    const ssAeadURL = `ss://${ssAeadUserinfo}@${CurrentDomain}:${CurrentPort}?plugin=v2ray-plugin;mode%3Dwebsocket;host%3D${CurrentDomain};path%3D%2F${SSPATH};${ssTlsParam}sni%3D${CurrentDomain};skip-cert-verify%3Dtrue;mux%3D0#${namePart}-SS`;
    const subscription = [vlsURL, troURL, ssURL, vlsHuURL, troHuURL, ssAeadURL, vlsXhH2URL, vlsXhH3URL].join('\n');
    const base64Content = Buffer.from(subscription).toString('base64');

    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end(base64Content + '\n');
  } else {
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    res.end('Not Found\n');
  }
});

// Custom DNS
function resolveHost(host) {
  return new Promise((resolve, reject) => {
    if (/^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/.test(host)) {
      resolve(host);
      return;
    }
    let attempts = 0;
    function tryNextDNS() {
      if (attempts >= DNS_SERVERS.length) {
        reject(new Error(`Failed to resolve ${host} with all DNS servers`));
        return;
      }
      const dnsServer = DNS_SERVERS[attempts];
      attempts++;
      const dnsQuery = `https://dns.google/resolve?name=${encodeURIComponent(host)}&type=A`;
      axios.get(dnsQuery, {
        timeout: 5000,
        headers: {
          'Accept': 'application/dns-json'
        }
      })
        .then(response => {
          const data = response.data;
          if (data.Status === 0 && data.Answer && data.Answer.length > 0) {
            const ip = data.Answer.find(record => record.type === 1);
            if (ip) {
              resolve(ip.data);
              return;
            }
          }
          tryNextDNS();
        })
        .catch(error => {
          tryNextDNS();
        });
    }

    tryNextDNS();
  });
}

// VLE-SS处理（send/duplex 由调用方注入：WS 用 ws.send + WebSocketStream，HTTPUpgrade 用 socket.write + socket）
function handleVlsConnection(send, duplex, msg) {
  // 首包截断时不要抛异常（会崩掉整个进程），直接返回 false 让调用方关掉这条流
  if (msg.length < 19) return false;
  const [VERSION] = msg;
  const id = msg.slice(1, 17);
  if (!id.every((v, i) => v == parseInt(uuid.substr(i * 2, 2), 16))) return false;

  let i = msg.slice(17, 18).readUInt8() + 19;
  if (msg.length < i + 2) return false;
  const port = msg.slice(i, i += 2).readUInt16BE(0);
  if (msg.length < i + 1) return false;
  const ATYP = msg.slice(i, i += 1).readUInt8();
  if (ATYP === 1 && msg.length < i + 4) return false;
  if (ATYP === 2 && (msg.length < i + 1 || msg.length < i + 1 + msg.slice(i, i + 1).readUInt8())) return false;
  if (ATYP === 3 && msg.length < i + 16) return false;
  if (ATYP !== 1 && ATYP !== 2 && ATYP !== 3) return false;
  const host = ATYP == 1 ? msg.slice(i, i += 4).join('.') :
    (ATYP == 2 ? new TextDecoder().decode(msg.slice(i + 1, i += 1 + msg.slice(i, i + 1).readUInt8())) :
      (ATYP == 3 ? msg.slice(i, i += 16).reduce((s, b, i, a) => (i % 2 ? s.concat(a.slice(i - 1, i + 1)) : s), []).map(b => b.readUInt16BE(0).toString(16)).join(':') : ''));

  if (isBlockedDomain(host)) {
    duplex.destroy();
    return false;
  }
  send(Buffer.from([VERSION, 0]));
  resolveHost(host)
    .then(resolvedIP => {
      net.connect({ host: resolvedIP, port }, function () {
        this.write(msg.slice(i));
        duplex.on('error', () => { }).pipe(this).on('error', () => { }).pipe(duplex);
      }).on('error', () => { });
    })
    .catch(error => {
      net.connect({ host, port }, function () {
        this.write(msg.slice(i));
        duplex.on('error', () => { }).pipe(this).on('error', () => { }).pipe(duplex);
      }).on('error', () => { });
    });

  return true;
}

// Tro-jan处理（send/duplex 由调用方注入，见 handleVlsConnection）
function handleTrojConnection(send, duplex, msg) {
  try {
    if (msg.length < 58) return false;
    const receivedPasswordHash = msg.slice(0, 56).toString();
    const possiblePasswords = [UUID];

    let matchedPassword = null;
    for (const pwd of possiblePasswords) {
      const hash = crypto.createHash('sha224').update(pwd).digest('hex');
      if (hash === receivedPasswordHash) {
        matchedPassword = pwd;
        break;
      }
    }

    if (!matchedPassword) return false;
    let offset = 56;
    if (msg[offset] === 0x0d && msg[offset + 1] === 0x0a) {
      offset += 2;
    }

    const cmd = msg[offset];
    if (cmd !== 0x01) return false;
    offset += 1;
    const atyp = msg[offset];
    offset += 1;
    let host, port;
    if (atyp === 0x01) {
      host = msg.slice(offset, offset + 4).join('.');
      offset += 4;
    } else if (atyp === 0x03) {
      const hostLen = msg[offset];
      offset += 1;
      host = msg.slice(offset, offset + hostLen).toString();
      offset += hostLen;
    } else if (atyp === 0x04) {
      host = msg.slice(offset, offset + 16).reduce((s, b, i, a) =>
        (i % 2 ? s.concat(a.slice(i - 1, i + 1)) : s), [])
        .map(b => b.readUInt16BE(0).toString(16)).join(':');
      offset += 16;
    } else {
      return false;
    }

    port = msg.readUInt16BE(offset);
    offset += 2;

    if (offset < msg.length && msg[offset] === 0x0d && msg[offset + 1] === 0x0a) {
      offset += 2;
    }

    if (isBlockedDomain(host)) {
      duplex.destroy();
      return false;
    }
    resolveHost(host)
      .then(resolvedIP => {
        net.connect({ host: resolvedIP, port }, function () {
          if (offset < msg.length) {
            this.write(msg.slice(offset));
          }
          duplex.on('error', () => { }).pipe(this).on('error', () => { }).pipe(duplex);
        }).on('error', () => { });
      })
      .catch(error => {
        net.connect({ host, port }, function () {
          if (offset < msg.length) {
            this.write(msg.slice(offset));
          }
          duplex.on('error', () => { }).pipe(this).on('error', () => { }).pipe(duplex);
        }).on('error', () => { });
      });

    return true;
  } catch (error) {
    return false;
  }
}

// Ss处理（SS-none 明文，保留兼容老节点；新节点请用 SS-AEAD）
function handleSsConnection(send, duplex, msg) {
  try {
    let offset = 0;
    const atyp = msg[offset];
    offset += 1;

    let host, port;
    if (atyp === 0x01) {
      host = msg.slice(offset, offset + 4).join('.');
      offset += 4;
    } else if (atyp === 0x03) {
      const hostLen = msg[offset];
      offset += 1;
      host = msg.slice(offset, offset + hostLen).toString();
      offset += hostLen;
    } else if (atyp === 0x04) {
      host = msg.slice(offset, offset + 16).reduce((s, b, i, a) =>
        (i % 2 ? s.concat(a.slice(i - 1, i + 1)) : s), [])
        .map(b => b.readUInt16BE(0).toString(16)).join(':');
      offset += 16;
    } else {
      return false;
    }

    port = msg.readUInt16BE(offset);
    offset += 2;

    if (isBlockedDomain(host)) {
      duplex.destroy();
      return false;
    }
    resolveHost(host)
      .then(resolvedIP => {
        net.connect({ host: resolvedIP, port }, function () {
          if (offset < msg.length) {
            this.write(msg.slice(offset));
          }
          duplex.on('error', () => { }).pipe(this).on('error', () => { }).pipe(duplex);
        }).on('error', () => { });
      })
      .catch(error => {
        net.connect({ host, port }, function () {
          if (offset < msg.length) {
            this.write(msg.slice(offset));
          }
          duplex.on('error', () => { }).pipe(this).on('error', () => { }).pipe(duplex);
        }).on('error', () => { });
      });

    return true;
  } catch (error) {
    return false;
  }
}

// 首包嗅探：VLESS / Trojan / SS-none 共用同一条流，靠首字节区分（WS 与 HTTPUpgrade 共用）
function dispatchFirstBytes(send, duplex, msg) {
  if (msg.length > 17 && msg[0] === 0) {
    const id = msg.slice(1, 17);
    if (id.every((v, i) => v == parseInt(uuid.substr(i * 2, 2), 16))) {
      if (!handleVlsConnection(send, duplex, msg)) duplex.destroy();
      return true;
    }
  }
  if (msg.length >= 58 && handleTrojConnection(send, duplex, msg)) return true;
  if (msg.length > 0 && (msg[0] === 0x01 || msg[0] === 0x03 || msg[0] === 0x04)) {
    if (handleSsConnection(send, duplex, msg)) return true;
  }
  return false;
}

// ---- Shadowsocks AEAD (aes-128-gcm over WS) ----
// 纯 JS 实现 SIP004 AEAD：主密钥 = MD5(密码)，子密钥 = HKDF-SHA1(主密钥, 盐, 'ss-subkey')，
// 分块格式 [加密长度(2+16)][加密载荷(N+16)]，载荷块 AAD = 加密后的长度块，nonce 为 12 字节小端计数器。
const SS_CIPHER = 'aes-128-gcm';
const SS_SALT_LEN = 16, SS_TAG_LEN = 16, SS_MAX_CHUNK = 0x3FFF;

function ssMasterKey(password) {
  return crypto.createHash('md5').update(password).digest(); // 16 字节，EVP_BytesToKey 单轮
}
function ssSubKey(masterKey, salt) {
  return Buffer.from(crypto.hkdfSync('sha1', masterKey, salt, 'ss-subkey', 16));
}
function ssNonce(counter) {
  const n = Buffer.alloc(12);
  n.writeBigUInt64LE(BigInt(counter), 0);
  return n;
}
function ssSeal(key, nonce, plain, aad) {
  const c = crypto.createCipheriv(SS_CIPHER, key, nonce);
  if (aad) c.setAAD(aad);
  return Buffer.concat([c.update(plain), c.final(), c.getAuthTag()]);
}
function ssOpen(key, nonce, sealed, aad) {
  const tag = sealed.slice(sealed.length - SS_TAG_LEN);
  const data = sealed.slice(0, sealed.length - SS_TAG_LEN);
  const d = crypto.createDecipheriv(SS_CIPHER, key, nonce);
  if (aad) d.setAAD(aad);
  d.setAuthTag(tag);
  return Buffer.concat([d.update(data), d.final()]);
}

// SS-AEAD 会话：输入密文流，解密后按 SS 地址头连接目标，目标回包再加密发回。
// sendEncrypted: (buf) => void，把加密回包发给客户端；close: () => void，关闭传输。
function createSsAeadSession(sendEncrypted, close) {
  const masterKey = ssMasterKey(SS_PASSWORD);
  let subkey = null, decNonce = 0, encNonce = 0;
  let buf = Buffer.alloc(0), tcp = null, closed = false;
  let plainBuf = Buffer.alloc(0);

  function fail() { if (!closed) { closed = true; try { close(); } catch (e) {} } }
  function encryptChunk(plain) {
    const lenBuf = Buffer.alloc(2);
    lenBuf.writeUInt16BE(plain.length, 0);
    const encLen = ssSeal(subkey, ssNonce(encNonce++), lenBuf);
    const encPay = ssSeal(subkey, ssNonce(encNonce++), plain, encLen);
    return Buffer.concat([encLen, encPay]);
  }
  function sendPlain(plain) {
    for (let off = 0; off < plain.length; off += SS_MAX_CHUNK) {
      sendEncrypted(encryptChunk(plain.slice(off, off + SS_MAX_CHUNK)));
    }
  }
  function parseHeader(plain) {
    let off = 0;
    const atyp = plain[off++];
    let host;
    if (atyp === 0x01) {
      if (plain.length < 1 + 4 + 2) return null;
      host = plain.slice(off, off + 4).join('.'); off += 4;
    } else if (atyp === 0x03) {
      const l = plain[off++];
      if (plain.length < 2 + l + 2) return null;
      host = plain.slice(off, off + l).toString(); off += l;
    } else if (atyp === 0x04) {
      if (plain.length < 1 + 16 + 2) return null;
      host = plain.slice(off, off + 16).reduce((s, b, i, a) => (i % 2 ? s.concat(a.slice(i - 1, i + 1)) : s), []).map(b => b.readUInt16BE(0).toString(16)).join(':'); off += 16;
    } else {
      return { bad: true };
    }
    const port = plain.readUInt16BE(off); off += 2;
    return { host, port, rest: plain.slice(off) };
  }
  function connectTarget(host, port, firstData) {
    if (isBlockedDomain(host)) { fail(); return; }
    const onConnect = () => { if (firstData.length) tcp.write(firstData); };
    const onData = (d) => { try { sendPlain(d); } catch (e) { fail(); } };
    resolveHost(host).then(resolvedIP => {
      tcp = net.connect({ host: resolvedIP, port }, onConnect);
      tcp.on('data', onData);
      tcp.on('error', fail); tcp.on('close', fail);
    }).catch(() => {
      tcp = net.connect({ host, port }, onConnect);
      tcp.on('data', onData);
      tcp.on('error', fail); tcp.on('close', fail);
    });
  }
  function onPlaintext(plain) {
    if (!tcp) {
      plainBuf = Buffer.concat([plainBuf, plain]);
      const h = parseHeader(plainBuf);
      if (!h) return; // 地址头还没收全，等更多数据
      if (h.bad) { fail(); return; }
      plainBuf = Buffer.alloc(0);
      connectTarget(h.host, h.port, h.rest);
    } else {
      tcp.write(plain);
    }
  }
  function push(chunk) {
    if (closed) return;
    buf = Buffer.concat([buf, chunk]);
    try {
      if (!subkey) {
        if (buf.length < SS_SALT_LEN) return;
        subkey = ssSubKey(masterKey, buf.slice(0, SS_SALT_LEN));
        buf = buf.slice(SS_SALT_LEN);
      }
      while (true) {
        if (buf.length < 2 + SS_TAG_LEN) return;
        const encLen = buf.slice(0, 2 + SS_TAG_LEN);
        const lenPlain = ssOpen(subkey, ssNonce(decNonce), encLen); // 先看长度，载荷到齐才推进 nonce
        const n = lenPlain.readUInt16BE(0);
        if (buf.length < 2 + SS_TAG_LEN + n + SS_TAG_LEN) return;
        const encPay = buf.slice(2 + SS_TAG_LEN, 2 + SS_TAG_LEN + n + SS_TAG_LEN);
        buf = buf.slice(2 + SS_TAG_LEN + n + SS_TAG_LEN);
        decNonce++; // 长度块 nonce 已消费
        const plain = ssOpen(subkey, ssNonce(decNonce++), encPay, encLen);
        onPlaintext(plain);
      }
    } catch (e) { fail(); }
  }
  return { push, destroy: fail };
}

// ---- HTTPUpgrade ----
// Xray/Shadowrocket 的 HTTPUpgrade 握手和 WS 一模一样（Upgrade: websocket + Sec-WebSocket-Key），
// 区别只在 101 之后：传的是原始字节流而不是 WS 帧。所以只能按路径分流，不能靠握手头判断。
// 实测抓包：Xray 26.10.31 客户端发送 GET /path + WS 握手头，收到 101 后直接发原始 VLESS 头。
function handleHttpUpgrade(req, socket, head) {
  const key = req.headers['sec-websocket-key'] || '';
  const accept = crypto.createHash('sha1').update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
  socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ' + accept + '\r\n\r\n');
  const send = (b) => { try { socket.write(b); } catch (e) {} };
  let chunks = head && head.length ? [head] : [];
  let len = head ? head.length : 0, decided = false, timer = null;
  const onData = (d) => {
    if (decided) return;
    chunks.push(d); len += d.length;
    if (len > 8192) { decided = true; clearTimeout(timer); socket.destroy(); return; }
    tryDispatch();
  };
  const tryDispatch = () => {
    if (decided) return;
    const msg = Buffer.concat(chunks);
    // VLESS 首包 ≥17 字节可判，Trojan 需 ≥58 字节；不够就继续等
    if (msg.length >= 58 || (msg.length >= 17 && msg[0] === 0)) {
      decided = true; clearTimeout(timer);
      socket.removeListener('data', onData);
      if (!dispatchFirstBytes(send, socket, msg)) socket.destroy();
    }
  };
  timer = setTimeout(() => {
    if (decided) return;
    decided = true;
    socket.removeListener('data', onData);
    if (!dispatchFirstBytes(send, socket, Buffer.concat(chunks))) socket.destroy();
  }, 500);
  socket.on('data', onData);
  socket.on('error', () => { clearTimeout(timer); });
  tryDispatch(); // head 里可能已经带了首包
}

// ---- XHTTP (SplitHTTP, mode auto) ----
// 实测 Xray 26.11.9 客户端走法（HTTP/1.1，本地抓包验证）：
//   GET  /<XHPATH>/<session-uuid>        下载流：服务端保持响应打开，下行字节直接写响应体（首包为 VLESS 响应头）
//   POST /<XHPATH>/<session-uuid>/<seq>  packet-up 上传：body 就是一个原始数据包
//   POST /<XHPATH>/<session-uuid>        stream-up 上传：chunked body 为原始上行流
//   POST /<XHPATH>/                      stream-one：同一请求 body 上行、响应体下行
// H2/H3 由边缘 TLS 层协商，源站只看到 HTTP/1.1，所以 H2/H3 两条链接除 alpn 外完全相同。
// 注意：VLESS-Enc 未加——纯 JS 实现需要 ML-KEM-768 握手，Node 自带 crypto 没有，得另引依赖，暂不做。
const xhttpSessions = new Map();

function xhttpSend(session, buf) {
  if (session.closed) return;
  if (session.downloadRes && !session.downloadRes.writableEnded) {
    try { session.downloadRes.write(buf); } catch (e) {}
  } else {
    session.pendingDown.push(buf);
  }
}

function xhttpDestroy(session) {
  if (session.closed) return;
  session.closed = true;
  clearTimeout(session.timer);
  if (session.id) xhttpSessions.delete(session.id);
  try { session.duplex.destroy(); } catch (e) {}
  try { if (session.downloadRes && !session.downloadRes.writableEnded) session.downloadRes.end(); } catch (e) {}
}

function xhttpAttachDownload(session, res) {
  session.downloadRes = res;
  // 告诉边缘代理不要缓冲这条长连接响应，否则 XHTTP 下行流会被憋住
  try { res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Cache-Control': 'no-cache', 'X-Accel-Buffering': 'no' }); } catch (e) {}
  for (const b of session.pendingDown) { try { res.write(b); } catch (e) {} }
  session.pendingDown = [];
  res.on('close', () => xhttpDestroy(session));
  // 未开始传输才设 30 秒超时；一旦首包判别通过就清掉，连接活到客户端断开为止
  if (!session.decided) {
    clearTimeout(session.timer);
    session.timer = setTimeout(() => xhttpDestroy(session), 30000);
  }
}

function xhttpPushUpstream(session, buf) {
  if (session.closed) return;
  if (session.decided) { try { session.duplex.push(buf); } catch (e) {} return; }
  session.chunks.push(buf); session.len += buf.length;
  if (session.len > 65536) { xhttpDestroy(session); return; }
  // 首包判别与 HTTPUpgrade 同款：VLESS ≥17 字节可判，Trojan 需 ≥58 字节
  const msg = Buffer.concat(session.chunks);
  if (msg.length >= 58 || (msg.length >= 17 && msg[0] === 0)) {
    session.decided = true;
    clearTimeout(session.timer);
    session.chunks = []; session.len = 0;
    if (!dispatchFirstBytes((b) => xhttpSend(session, b), session.duplex, msg)) xhttpDestroy(session);
  }
}

function xhttpGetSession(id) {
  let s = xhttpSessions.get(id);
  if (!s) {
    s = { id, duplex: null, downloadRes: null, chunks: [], len: 0, decided: false, timer: null, seqBuf: new Map(), nextSeq: 0, closed: false, pendingDown: [] };
    s.duplex = new Duplex({
      read() {},
      write(chunk, enc, cb) { xhttpSend(s, chunk); cb(); },
      final(cb) { try { if (s.downloadRes && !s.downloadRes.writableEnded) s.downloadRes.end(); } catch (e) {} cb(); }
    });
    s.timer = setTimeout(() => xhttpDestroy(s), 30000);
    xhttpSessions.set(id, s);
  }
  return s;
}

function handleXhttp(req, res) {
  const pathname = (req.url || '').split('?')[0];
  const rest = pathname.slice(XHPATH.length + 1); // 去掉 "/<XHPATH>"
  const parts = rest.split('/').filter(Boolean);
  if (req.method === 'GET' && parts.length === 1) {
    const session = xhttpGetSession(parts[0]);
    if (session.downloadRes) { try { res.writeHead(409); res.end(); } catch (e) {} return; }
    xhttpAttachDownload(session, res);
    return;
  }
  if (req.method === 'POST' && parts.length === 0) {
    // stream-one：同一请求 body 上行、响应体下行
    const session = xhttpGetSession('one-' + crypto.randomUUID());
    xhttpAttachDownload(session, res);
    req.on('data', (d) => xhttpPushUpstream(session, d));
    req.on('end', () => { try { session.duplex.end(); } catch (e) {} });
    req.on('error', () => xhttpDestroy(session));
    return;
  }
  if (req.method === 'POST' && parts.length === 1) {
    // stream-up：chunked body 为原始上行流
    const session = xhttpGetSession(parts[0]);
    req.on('data', (d) => xhttpPushUpstream(session, d));
    req.on('end', () => { try { res.writeHead(200); res.end(); } catch (e) {} });
    req.on('error', () => xhttpDestroy(session));
    return;
  }
  if (req.method === 'POST' && parts.length === 2) {
    // packet-up：body 就是一个原始数据包，按 seq 顺序投递
    const seq = parseInt(parts[1], 10);
    const session = xhttpGetSession(parts[0]);
    const bufs = [];
    req.on('data', (d) => bufs.push(d));
    req.on('end', () => {
      try { res.writeHead(200); res.end(); } catch (e) {}
      const pkt = Buffer.concat(bufs);
      if (!Number.isFinite(seq)) { xhttpPushUpstream(session, pkt); return; }
      session.seqBuf.set(seq, pkt);
      while (session.seqBuf.has(session.nextSeq)) {
        const b = session.seqBuf.get(session.nextSeq);
        session.seqBuf.delete(session.nextSeq);
        session.nextSeq++;
        xhttpPushUpstream(session, b);
        if (session.closed) break;
      }
    });
    req.on('error', () => xhttpDestroy(session));
    return;
  }
  try { res.writeHead(404); res.end(); } catch (e) {}
}

// Ws handler（noServer：由 upgrade 路由按路径分流，HU 路径不进 ws）
const wss = new WebSocket.Server({ noServer: true });
wss.on('connection', (ws, req) => {
  const url = req.url || '';
  const pathname = url.split('?')[0];

  if (pathname === `/${SSPATH}`) {
    // SS-AEAD over WS：v2ray-plugin 把原始 SS 流包进 WS 消息
    const session = createSsAeadSession(
      (enc) => { try { ws.send(enc); } catch (e) {} },
      () => { try { ws.close(); } catch (e) {} }
    );
    ws.on('message', (data) => session.push(Buffer.from(data)));
    ws.on('error', () => session.destroy());
    ws.on('close', () => session.destroy());
    return;
  }

  if (!url.startsWith(`/${WSPATH}`)) {
    ws.close();
    return;
  }

  // 注意：不能先 createWebSocketStream 再用 once('message') 取首包——
  // createWebSocketStream 会把每条消息都推进 duplex，同时 once 也拿到同一条，
  // 首包会被重复送进目标流（纯 HTTP 目标能容忍，TLS 目标握手会被垃圾字节打断）。
  // 改成先攒首包、判别通过后再建 duplex，后续消息只走 duplex。
  const send = (b) => { try { ws.send(b); } catch (e) {} };
  let chunks = [], len = 0, decided = false, timer = null;
  const tryDispatch = () => {
    if (decided) return;
    const msg = Buffer.concat(chunks);
    if (msg.length >= 58 || (msg.length >= 17 && msg[0] === 0)) {
      decided = true;
      clearTimeout(timer);
      ws.removeListener('message', onMsg);
      const duplex = createWebSocketStream(ws);
      let ok = false;
      try { ok = dispatchFirstBytes(send, duplex, msg); } catch (e) { ok = false; }
      if (!ok) { try { ws.close(); } catch (e) {} try { duplex.destroy(); } catch (e) {} }
    }
  };
  const onMsg = (msg) => {
    if (decided) return;
    const b = Buffer.from(msg);
    chunks.push(b); len += b.length;
    if (len > 8192) { decided = true; clearTimeout(timer); try { ws.close(); } catch (e) {} return; }
    tryDispatch();
  };
  timer = setTimeout(() => {
    if (decided) return;
    decided = true;
    ws.removeListener('message', onMsg);
    const duplex = createWebSocketStream(ws);
    let ok = false;
    try { ok = dispatchFirstBytes(send, duplex, Buffer.concat(chunks)); } catch (e) { ok = false; }
    if (!ok) { try { ws.close(); } catch (e) {} try { duplex.destroy(); } catch (e) {} }
  }, 500);
  ws.on('message', onMsg);
  ws.on('error', () => { clearTimeout(timer); });
});

// upgrade 路由：HU 路径优先（它也是 WSPATH 前缀，必须先判），其余 WS 路径进 ws
httpServer.on('upgrade', (req, socket, head) => {
  const pathname = (req.url || '').split('?')[0];
  if (pathname === `/${HUPATH}`) { handleHttpUpgrade(req, socket, head); return; }
  if (pathname === `/${SSPATH}` || pathname.startsWith(`/${WSPATH}`)) {
    wss.handleUpgrade(req, socket, head, (ws) => wss.emit('connection', ws, req));
    return;
  }
  socket.destroy();
});

const getDownloadUrl = () => {
  const arch = os.arch();
  if (arch === 'arm' || arch === 'arm64' || arch === 'aarch64') {
    if (!NEZHA_PORT) {
      return 'https://arm64.ssss.nyc.mn/v1';
    } else {
      return 'https://arm64.ssss.nyc.mn/agent';
    }
  } else {
    if (!NEZHA_PORT) {
      return 'https://amd64.ssss.nyc.mn/v1';
    } else {
      return 'https://amd64.ssss.nyc.mn/agent';
    }
  }
};

const downloadFile = async () => {
  if (!NEZHA_SERVER && !NEZHA_KEY) return;

  try {
    const url = getDownloadUrl();
    const response = await axios({
      method: 'get',
      url: url,
      responseType: 'stream'
    });

    const writer = fs.createWriteStream('npm');
    response.data.pipe(writer);

    return new Promise((resolve, reject) => {
      writer.on('finish', () => {
        console.log('npm download successfully');
        exec('chmod +x npm', (err) => {
          if (err) reject(err);
          resolve();
        });
      });
      writer.on('error', reject);
    });
  } catch (err) {
    throw err;
  }
};

const runnz = async () => {
  try {
    const status = execSync('ps aux | grep -v "grep" | grep "./[n]pm"', { encoding: 'utf-8' });
    if (status.trim() !== '') {
      console.log('npm is already running, skip running...');
      return;
    }
  } catch (e) {
    // 进程不存在时继续运行nezha
  }

  await downloadFile();
  let command = '';
  let tlsPorts = ['443', '8443', '2096', '2087', '2083', '2053'];
  if (NEZHA_SERVER && NEZHA_PORT && NEZHA_KEY) {
    const NEZHA_TLS = tlsPorts.includes(NEZHA_PORT) ? '--tls' : '';
    command = `setsid nohup ./npm -s ${NEZHA_SERVER}:${NEZHA_PORT} -p ${NEZHA_KEY} ${NEZHA_TLS} --disable-auto-update --report-delay 4 --skip-conn --skip-procs >/dev/null 2>&1 &`;
  } else if (NEZHA_SERVER && NEZHA_KEY) {
    if (!NEZHA_PORT) {
      const port = NEZHA_SERVER.includes(':') ? NEZHA_SERVER.split(':').pop() : '';
      const NZ_TLS = tlsPorts.includes(port) ? 'true' : 'false';
      const configYaml = `client_secret: ${NEZHA_KEY}
debug: false
disable_auto_update: true
disable_command_execute: false
disable_force_update: true
disable_nat: false
disable_send_query: false
gpu: false
insecure_tls: true
ip_report_period: 1800
report_delay: 4
server: ${NEZHA_SERVER}
skip_connection_count: true
skip_procs_count: true
temperature: false
tls: ${NZ_TLS}
use_gitee_to_upgrade: false
use_ipv6_country_code: false
uuid: ${UUID}`;

      fs.writeFileSync('config.yaml', configYaml);
    }
    command = `setsid nohup ./npm -c config.yaml >/dev/null 2>&1 &`;
  } else {
    // console.log('NEZHA variable is empty, skip running');
    return;
  }

  try {
    exec(command, { shell: '/bin/bash' }, (err) => {
      if (err) console.error('npm running error:', err);
      else console.log('npm is running');
    });
  } catch (error) {
    console.error(`error: ${error}`);
  }
};

async function addAccessTask() {
  if (!AUTO_ACCESS) return;

  if (!DOMAIN) {
    return;
  }
  const fullURL = `https://${DOMAIN}/${SUB_PATH}`;
  try {
    const res = await axios.post("https://oooo.serv00.net/add-url", {
      url: fullURL
    }, {
      headers: {
        'Content-Type': 'application/json'
      }
    });
    console.log('Automatic Access Task added successfully');
  } catch (error) {
    // console.error('Error adding Task:', error.message);
  }
}

const delFiles = () => {
  ['npm', 'config.yaml'].forEach(file => fs.unlink(file, () => { }));
};

httpServer.listen(PORT, () => {
  runnz();
  setTimeout(() => {
    delFiles();
  }, 180000);
  addAccessTask();
  console.log(`Server is running on port ${PORT}`);
});