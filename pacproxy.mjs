#!/usr/bin/env node
// 本地 PAC 转发代理 v3：PAC 分流 + 请求日志 + 来源进程追踪 + HTTPS MITM 解密
// - 每 5 分钟重新拉取 PAC，自己求值 FindProxyForURL
// - 普通 HTTP：按规则直连或转发上游代理；HTTPS：MITM 解密（客户端需信任 CA）
// - 管理页 http://127.0.0.1:3130/：查看/删除请求记录，点行看完整请求/响应头与 body
// 用法: node pacproxy.mjs [config.json路径]（默认脚本同目录 config.json）
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import tls from "node:tls";
import net from "node:net";
import { execFile as execFileCb, execFileSync } from "node:child_process";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const execFile = promisify(execFileCb);
const PROJECT_DIR = dirname(fileURLToPath(import.meta.url));
const CONFIG_PATH = process.argv[2] || join(PROJECT_DIR, "config.json");
function readConfig() {
  try {
    const c = JSON.parse(fs.readFileSync(CONFIG_PATH, "utf8"));
    return { port: c.port, adminPort: c.adminPort, pacUrl: c.pacUrl, refreshMs: c.refreshMs };
  } catch (e) {
    console.error(`读取配置 ${CONFIG_PATH} 失败: ${e.message}`);
    return {};
  }
}
const config = readConfig();
const PORT = Number(process.env.PORT || config.port || 3128);
const ADMIN_PORT = Number(process.env.ADMIN_PORT || config.adminPort || 3130);
const DEBUG = !!process.env.DEBUG;
const MITM = process.env.MITM !== "0"; // 默认开启
const REFRESH_MS = Number(config.refreshMs || 5 * 60 * 1000);
const LOG_MAX = 5000;
const BODY_CAP = 64 * 1024;

// ---------- 请求日志 ----------
let logSeq = 0;
let recording = true; // 管理页可关闭：关闭后不再记录新请求
const requestLog = []; // {id, ts, kind, method, host, rule, upstream, status, error, pid, proc, reqH, reqBody, resH, resBody}
function logRequest(entry) {
  if (!recording || entry.admin) return;
  entry.id = ++logSeq;
  entry.ts = new Date().toISOString();
  requestLog.push(entry);
  if (requestLog.length > LOG_MAX) requestLog.shift();
  if (DEBUG) console.log(`[${entry.ts}] ${entry.kind} ${entry.method} ${entry.host} rule=${entry.rule} via=${entry.upstream} -> ${entry.status ?? entry.error ?? ""} (${entry.proc ?? "?"} pid=${entry.pid ?? "?"})`);
}

// ---------- 追踪请求来源进程 ----------
// 客户端源端口 → /proc/net/tcp(6) 找 socket inode → /proc/*/fd 定位持有进程
const procCache = new Map(); // srcPort -> {at, info}，TTL 30s
function findClientProc(srcPort) {
  const hit = procCache.get(srcPort);
  if (hit && Date.now() - hit.at < 30_000) return hit.info;
  const info = scanClientProc(srcPort);
  procCache.set(srcPort, { at: Date.now(), info });
  return info;
}
function scanClientProc(srcPort) {
  let inode = null;
  for (const table of ["/proc/net/tcp", "/proc/net/tcp6"]) {
    let lines;
    try { lines = fs.readFileSync(table, "utf8").split("\n"); } catch { continue; }
    for (const line of lines) {
      const f = line.trim().split(/\s+/);
      if (f.length < 10) continue;
      const lp = parseInt(f[1].split(":")[1], 16);
      const rp = parseInt(f[2].split(":")[1], 16);
      if (lp === srcPort && rp === PORT && f[3] === "01") { inode = f[9]; break; }
    }
    if (inode) break;
  }
  if (!inode) return null;
  let pids;
  try { pids = fs.readdirSync("/proc").filter((d) => /^\d+$/.test(d)); } catch { return null; }
  for (const pid of pids) {
    let fds;
    try { fds = fs.readdirSync(`/proc/${pid}/fd`); } catch { continue; }
    for (const fd of fds) {
      try {
        if (fs.readlinkSync(`/proc/${pid}/fd/${fd}`) !== `socket:[${inode}]`) continue;
        const cmd = fs.readFileSync(`/proc/${pid}/cmdline`, "utf8").replace(/\0/g, " ").trim();
        const argv0 = cmd.split(" ")[0].split("/").pop();
        return { pid: Number(pid), proc: cmd ? `${argv0}(pid=${pid})` : `(pid=${pid})`, fullCmd: cmd };
      } catch { continue; }
    }
  }
  return null;
}

// ---------- PAC 求值 ----------
const SHIMS = `
  function dnsResolve(h){ return null; }
  function isPlainHostName(h){ return h.indexOf(".") === -1; }
  function isInNet(){ return false; }
  function isResolvable(){ return false; }
  function myIpAddress(){ return "127.0.0.1"; }
  function shExpMatch(str, pattern){
    function esc(s){ return s.replace(/[.+?^$()|[\\]{}]/g, "\\\\$&"); }
    return new RegExp("^" + pattern.split("*").map(esc).join(".*") + "$", "i").test(str);
  }
`;
let findProxy = null;
let pacUrl = config.pacUrl;
function loadPac() {
  const url = readConfig().pacUrl || pacUrl;
  if (!url) { console.error("配置里没有 pacUrl"); return; }
  pacUrl = url;
  fetch(url).then((r) => r.text()).then((src) => {
    try { findProxy = new Function(SHIMS + src + "; return FindProxyForURL;")(); }
    catch (e) { console.error("PAC eval 失败:", e.message); }
    console.log("PAC loaded/refreshed:", url);
  }).catch((e) => console.error("PAC 拉取失败:", url, e.message));
}
loadPac();
setInterval(loadPac, REFRESH_MS);
function resolveRule(host) {
  if (!findProxy) return "DIRECT";
  try {
    const ret = findProxy(`http://${host}/`, host) || "DIRECT";
    return ret.split(";")[0].trim();
  } catch { return "DIRECT"; }
}

// ---------- MITM CA 与每域证书 ----------
const MITM_DIR = join(homedir(), ".pac-proxy-mitm");
const CA_KEY = join(MITM_DIR, "ca.key");
const CA_CRT = join(MITM_DIR, "ca.crt");
let mitmReady = false;

function initMitmCA() {
  if (!MITM) return false;
  try {
    fs.mkdirSync(MITM_DIR, { recursive: true });
    if (!fs.existsSync(CA_KEY) || !fs.existsSync(CA_CRT)) {
      execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", CA_KEY, "-out", CA_CRT, "-days", "3650",
        "-subj", "/CN=PAC Proxy MITM CA"], { timeout: 30_000 });
      console.log(`生成新 CA: ${CA_CRT}（需要客户端信任）`);
    }
    mitmReady = true;
  } catch (e) {
    console.error("CA 初始化失败，MITM 已禁用:", e.message);
    return false;
  }
  return true;
}
const leafCache = new Map(); // host -> secureContext
function getSecureContext(servername) {
  let ctx = leafCache.get(servername);
  if (ctx) return ctx;
  const key = join(MITM_DIR, "leaf.key"), csr = join(MITM_DIR, "leaf.csr"),
        crt = join(MITM_DIR, "leaf.crt"), ext = join(MITM_DIR, "leaf.ext");
  execFileSync("openssl", ["req", "-new", "-newkey", "rsa:2048", "-nodes",
    "-keyout", key, "-out", csr, "-subj", `/CN=${servername}`], { timeout: 30_000 });
  fs.writeFileSync(ext, `subjectAltName=DNS:${servername}\n`);
  execFileSync("openssl", ["x509", "-req", "-in", csr, "-CA", CA_CRT, "-CAkey", CA_KEY,
    "-CAcreateserial", "-out", crt, "-days", "825", "-extfile", ext], { timeout: 30_000 });
  ctx = tls.createSecureContext({ key: fs.readFileSync(key), cert: fs.readFileSync(crt) });
  leafCache.set(servername, ctx);
  return ctx;
}

// ---------- 内容捕获 ----------
function captureStream(stream, sink) {
  let size = 0;
  stream.on("data", (chunk) => {
    size += chunk.length;
    if (size <= BODY_CAP) sink.buf = (sink.buf ? Buffer.concat([sink.buf, chunk]) : chunk);
    else sink.trunc = true;
  });
}
function bufToText(b) { return b ? b.toString("utf8") : ""; }
function fmtHeaders(h) {
  return Object.entries(h ?? {}).map(([k, v]) => `${k}: ${v}`).join("\n");
}

// ---------- 统一请求处理（普通 HTTP + MITM 解密后的 HTTPS）----------
function handleHttp(req, res, { viaMitm = false } = {}) {
  const target = new URL(req.url.startsWith("/") ? `http://${req.headers.host}${req.url}` : req.url);
  const host = target.hostname;
  const rule = resolveRule(host);
  const sock0 = req.socket._parent ?? req.socket; // TLSSocket → 原始 socket
  const entry = { kind: viaMitm ? "HTTPS(MITM)" : "HTTP", method: req.method, host, rule, ...(sock0._clientProc ?? findClientProc(sock0.remotePort)) ?? {} };
  if (target.port === String(ADMIN_PORT) && (host === "127.0.0.1" || host === "localhost")) entry.admin = true;
  entry.reqH = `${req.method} ${req.method === "CONNECT" ? "" : target.href}\n` + fmtHeaders(req.headers);
  const reqSink = { buf: null, trunc: false };
  captureStream(req, reqSink);
  const resSink = { buf: null, trunc: false };
  let out;
  const onRes = (up) => {
    entry.status = up.statusCode;
    entry.resH = `${up.httpVersion} ${up.statusCode} ${up.statusMessage}\n` + fmtHeaders(up.headers);
    captureStream(up, resSink);
    logRequest(entry);
    res.writeHead(up.statusCode, up.headers);
    up.pipe(res);
    up.on("close", finishBody); // 响应结束后补记 body（覆盖 MITM-PROXY 路径）
  };
  const finishBody = () => {
    entry.resBody = bufToText(resSink.buf) + (resSink.trunc ? `\n…[截断,上限 ${BODY_CAP}B]` : "");
    const i = requestLog.findIndex((e) => e.id === entry.id);
    if (i >= 0) requestLog[i] = entry;
  };
  const onUpErr = (e) => {
    entry.error = e.message;
    entry.status = 502;
    logRequest(entry);
    if (!res.headersSent) res.writeHead(502);
    res.end(String(e));
  };
  if (!viaMitm && rule === "DIRECT") {
    entry.upstream = "DIRECT";
    out = http.request(target, { method: req.method, headers: req.headers }, onRes);
  } else if (!viaMitm) {
    const [ph, pp] = rule.replace(/^PROXY\s*/, "").split(":");
    entry.upstream = rule;
    out = http.request({
      host: ph, port: Number(pp) || 80, method: req.method, path: target.href,
      headers: { ...req.headers, host: target.host },
    }, onRes);
  } else {
    // MITM 解密后的 HTTPS 请求：按规则重建出口
    entry.upstream = rule;
    const base = { method: req.method, path: target.href, headers: { ...req.headers, host: target.host } };
    if (rule === "DIRECT") {
      out = https.request({ ...base, host, port: 443, agent: false }, onRes);
    } else {
      const [ph, pp] = rule.replace(/^PROXY\s*/, "").split(":");
      const conn = http.request({ host: ph, port: Number(pp) || 80, method: "CONNECT", path: `${host}:443` });
      conn.on("connect", (cRes, sock) => {
        if (cRes.statusCode !== 200) {
          entry.error = `上游 CONNECT 失败: ${cRes.statusCode}`;
          entry.status = 502;
          logRequest(entry);
          if (!res.headersSent) res.writeHead(502);
          return res.end(entry.error);
        }
        const tlsSock = tls.connect({ socket: sock, servername: host }, () => {
          out = https.request({ ...base, host, port: 443, agent: false, createConnection: () => tlsSock }, onRes);
          out.on("error", onUpErr);
          req.pipe(out);
        });
        tlsSock.on("error", onUpErr);
      });
      conn.on("error", onUpErr);
      conn.end();
      req.on("end", () => {
        entry.reqBody = bufToText(reqSink.buf) + (reqSink.trunc ? `\n…[截断,上限 ${BODY_CAP}B]` : "");
        const i = requestLog.findIndex((e) => e.id === entry.id);
        if (i >= 0) requestLog[i] = entry;
      });
      return;
    }
  }
  out.on("error", onUpErr);
  out.on("close", finishBody);
  req.on("end", () => {
    entry.reqBody = bufToText(reqSink.buf) + (reqSink.trunc ? `\n…[截断,上限 ${BODY_CAP}B]` : "");
    const i = requestLog.findIndex((e) => e.id === entry.id);
    if (i >= 0) requestLog[i] = entry;
  });
  req.pipe(out);
}
let mitmServer = null;
if (initMitmCA()) {
  mitmServer = https.createServer({ SNICallback: (servername, cb) => {
    try { cb(null, getSecureContext(servername)); }
    catch (e) { cb(e); }
  }});
  mitmServer.on("connection", (sock) => {
    sock._clientProc = sock._parent?._clientProc ?? findClientProc(sock.remotePort);
  });
  mitmServer.on("request", (req, res) => handleHttp(req, res, { viaMitm: true }));
  mitmServer.on("clientError", (_e, sock) => sock.destroy());
}

const server = http.createServer();
server.on("connection", (sock) => { sock._clientProc = findClientProc(sock.remotePort); });

// ---------- CONNECT ----------
server.on("connect", (req, clientSock, head) => {
  const [host, port] = req.url.split(":");
  const rule = resolveRule(host);
  const entry = { kind: "CONNECT", method: "CONNECT", host: req.url, rule, ...clientSock._clientProc ?? {} };
  entry.reqH = fmtHeaders(req.headers);
  entry.reqBody = "(CONNECT 只建立隧道，请求/响应内容见对应 HTTPS(MITM) 行)";

  // MITM：伪装目标站点完成 TLS，解密后的请求进 mitmServer
  if (mitmServer && Number(port) === 443) {
    entry.status = 200;
    entry.upstream = "MITM(本机解密)";
    entry.resBody = "(HTTPS 隧道已由 MITM 解密——请点击同目标 host 的 HTTPS(MITM) 行查看真实请求/响应)";
    logRequest(entry);
    clientSock.write("HTTP/1.1 200 Connection Established\r\n\r\n");
    if (head?.length) clientSock.unshift(head);
    mitmServer.emit("connection", clientSock);
    return;
  }

  const finish = (sock, upstreamHead) => {
    entry.upstream = rule === "DIRECT" ? "DIRECT" : rule;
    entry.status = 200;
    entry.resH = upstreamHead;
    entry.resBody = "(TLS 加密内容不可见)";
    logRequest(entry);
    clientSock.write("HTTP/1.1 200 Connection Established\r\n\r\n");
    if (head?.length) sock.write(head);
    sock.pipe(clientSock);
    clientSock.pipe(sock);
    sock.on("error", () => clientSock.destroy());
    clientSock.on("error", () => sock.destroy());
  };
  if (rule === "DIRECT") {
    finish(net.connect(Number(port) || 443, host), "(直连，无上游响应头)");
  } else {
    const [ph, pp] = rule.replace(/^PROXY\s*/, "").split(":");
    const sock = net.connect(Number(pp) || 80, ph);
    let buf = "";
    sock.on("connect", () =>
      sock.write(`CONNECT ${req.url} HTTP/1.1\r\nHost: ${req.url}\r\n\r\n`));
    sock.on("data", function onData(chunk) {
      buf += chunk;
      if (!buf.includes("\r\n\r\n")) return;
      sock.removeListener("data", onData);
      if (/^HTTP\/1\.[01] 200/.test(buf)) {
        const rest = buf.slice(buf.indexOf("\r\n\r\n") + 4);
        finish(sock, buf.split("\r\n\r\n")[0]);
        if (rest) sock.unshift(Buffer.from(rest));
      } else {
        entry.error = "upstream refused: " + buf.split("\r\n")[0];
        entry.status = 502;
        entry.resH = buf.split("\r\n\r\n")[0];
        logRequest(entry);
        clientSock.end(`HTTP/1.1 502 upstream CONNECT refused: ${buf.split("\r\n")[0]}\r\n\r\n`);
        sock.destroy();
      }
    });
    sock.on("error", (e) => {
      entry.error = "unreachable: " + e.message;
      entry.status = 502;
      logRequest(entry);
      clientSock.end(`HTTP/1.1 502 upstream unreachable: ${e.message}\r\n\r\n`);
    });
  }
});

// ---------- 普通 HTTP ----------
server.on("request", (req, res) => handleHttp(req, res, { viaMitm: false }));

// ---------- 管理页（查看/删除请求记录）----------
const admin = http.createServer((req, res) => {
  const u = new URL(req.url, "http://admin");
  if (u.pathname.startsWith("/api/logs/")) {
    const id = Number(u.pathname.split("/")[3]);
    const entry = requestLog.find((e) => e.id === id);
    res.writeHead(entry ? 200 : 404, { "content-type": "application/json" });
    return res.end(JSON.stringify(entry ?? { error: "not found" }));
  }
  if (u.pathname === "/api/recording") {
    if (req.method === "POST") recording = u.searchParams.get("enabled") === "1";
    res.writeHead(200, { "content-type": "application/json" });
    return res.end(JSON.stringify({ recording }));
  }
  if (u.pathname === "/api/logs") {
    if (req.method === "DELETE") {
      if (u.searchParams.get("id")) {
        const id = Number(u.searchParams.get("id"));
        const i = requestLog.findIndex((e) => e.id === id);
        if (i >= 0) requestLog.splice(i, 1);
      } else requestLog.length = 0;
      res.writeHead(204); return res.end();
    }
    res.writeHead(200, { "content-type": "application/json" });
    return res.end(JSON.stringify(requestLog));
  }
  if (u.pathname === "/") {
    res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    return res.end(`<!doctype html><meta charset=utf-8><title>PAC proxy 请求记录</title>
<style>body{font-family:system-ui,sans-serif;margin:24px}table{border-collapse:collapse;width:100%}
td,th{border:1px solid #ccc;padding:4px 8px;font-size:13px}th{background:#f4f4f4;text-align:left}
.del{color:#c00;cursor:pointer;border:none;background:none}.del:hover{text-decoration:underline}
#bar{margin-bottom:12px;display:flex;gap:12px;align-items:center}button{padding:4px 10px}</style>
<div id=bar><h2 style=margin:0>PAC proxy 请求记录（共 <span id=n>0</span> 条）</h2>
<label title="关闭后不再记录新请求"><input type=checkbox id=rec checked onchange=setRec()> 记录</label>
<button onclick="fetch('/api/logs',{method:'DELETE'}).then(load)">清空全部</button>
<label><input type=checkbox id=auto onchange=toggle()> 自动刷新</label>
<span style=color:#888>PAC: ${pacUrl} | 配置: ${CONFIG_PATH} | MITM: ${mitmReady ? "on" : "off"}${mitmReady ? "" : "（HTTPS 仅隧道，看不到明文）"}</span></div>
<table id=t><thead><tr><th>#</th><th>时间</th><th>进程</th><th>类型</th><th>方法</th><th>目标</th><th>PAC 规则</th><th>上游</th><th>状态</th><th></th></tr></thead><tbody></tbody></table>
<div id=d style="display:none;margin-top:16px"><h3>详情 #<span id=did></span></h3>
<div style=display:flex;gap:24px><pre id=dq style="white-space:pre-wrap;background:#f7f7f7;padding:12px;flex:1;font-size:12px"></pre>
<pre id=ds style="white-space:pre-wrap;background:#f2f7ff;padding:12px;flex:1;font-size:12px"></pre></div>
<button onclick="document.getElementById('d').style.display='none'">关闭详情</button></div>
<script>
const esc = s => String(s ?? "").replace(/[<>&"]/g, c => ({'<':'&lt;','>':'&gt;','&':'&amp;','"':'&quot;'}[c]));
async function load(){
  const rows = await (await fetch('/api/logs')).json();
  document.getElementById('n').textContent = rows.length;
  document.querySelector('#t tbody').innerHTML = rows.slice().reverse().map(r =>
    \`<tr style="cursor:pointer" onclick="detail(\${r.id})"><td>\${r.id}</td><td>\${esc(r.ts)}</td><td>\${esc(r.proc ?? "?")}</td><td>\${esc(r.kind)}</td><td>\${esc(r.method)}</td>
     <td>\${esc(r.host)}</td><td>\${esc(r.rule)}</td><td>\${esc(r.upstream)}</td>
     <td>\${r.error ? esc(r.status + ' ' + r.error) : esc(r.status)}</td>
     <td><button onclick="event.stopPropagation();detail(\${r.id})">详情</button> <button class=del onclick="event.stopPropagation();del(\${r.id})">删除</button></td></tr>\`).join('');
}
async function detail(id){
  let e = await (await fetch('/api/logs/' + id)).json();
  let note = '';
  // CONNECT 行自动联查同目标的解密记录，直接显示真实内容
  if (e.kind === "CONNECT") {
    const rows = await (await fetch('/api/logs')).json();
    const host = e.host.split(":")[0];
    const mitm = rows.filter(r => r.kind === "HTTPS(MITM)" && r.host === host).pop();
    if (mitm) { e = mitm; note = '（CONNECT 隧道 ' + esc(e.host) + ' 已解密，以下为真实内容）'; }
    else {
      note = '（该隧道尚无解密记录——TLS 握手可能未完成或客户端未信任 CA）';
      e = { ...e, reqBody: '(无解密内容，见上方提示)', resBody: '(无解密内容，见上方提示)' };
    }
  }
  document.getElementById('did').textContent = e.id + (note ? ' · ' + note : '');
  document.getElementById('dq').textContent = '── 请求 ──\\n' + (e.reqH ?? '') + '\\n\\n' + (e.reqBody ?? '(body 未记录)');
  document.getElementById('ds').textContent = '── 响应 ──\\n' + (e.resH ?? '') + '\\n\\n' + (e.resBody ?? '(body 未记录)');
  document.getElementById('d').style.display = 'block';
  document.getElementById('d').scrollIntoView();
}
async function del(id){ await fetch('/api/logs?id=' + id, {method:'DELETE'}); load(); }
async function setRec(){
  const enabled = document.getElementById('rec').checked;
  await fetch('/api/recording?enabled=' + (enabled ? 1 : 0), {method:'POST'});
}
let timer = null;
function toggle(){ timer = clearInterval(timer); if (document.getElementById('auto').checked) timer = setInterval(load, 3000); }
load();
</script>`);
  }
  res.writeHead(404); res.end();
});

server.listen(PORT, "127.0.0.1", () => {
  console.log(`PAC proxy on 127.0.0.1:${PORT} -> ${pacUrl} | 配置 ${CONFIG_PATH} | 管理页 http://127.0.0.1:${ADMIN_PORT}/`);
  if (mitmReady)
    console.log(`MITM CA: ${CA_CRT}\n让客户端信任: curl 用 --cacert ${CA_CRT}；系统级: sudo cp ${CA_CRT} /usr/local/share/ca-certificates/pac-mitm.crt && sudo update-ca-certificates；Chrome: 证书管理器导入并设为信任`);
  else console.log("MITM 关闭（MITM=0 或 CA 初始化失败），HTTPS 仅隧道转发");
});
admin.listen(ADMIN_PORT, "127.0.0.1", () => console.log(`Admin UI on 127.0.0.1:${ADMIN_PORT}`));
