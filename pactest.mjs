#!/usr/bin/env node
// 复刻 https://ip.skk.moe/split-tunnel：查看访问不同网站时使用的出口 IP（按 PAC 分流）
// 用法: node pactest.mjs            CLI 输出表格
//       node pactest.mjs --serve    同时启动本地页面 http://127.0.0.1:3131/ （点按钮检测）
// 探测方式与原站一致：各站点探针返回客户端出口 IP（trace / JSONP / 响应头），再用 api.ip.sb 查归属地。
import http from "node:http";
import { execFile as execFileCb } from "node:child_process";
import { promisify } from "node:util";

const execFile = promisify(execFileCb);
const UI_PORT = Number(process.env.UI_PORT || 3131);
const TIMEOUT = 12_000;

// 与原站相同的网站列表和探针（探测域名 → 从哪取出口 IP）
const TARGETS = [
  { label: "阿里巴巴",   cat: "国内", probe: "dns-detect.alicdn.com",     via: "json" },
  { label: "网易",       cat: "国内", probe: "necaptcha.nosdn.127.net",  via: "header:cdn-user-ip" },
  { label: "字节跳动",   cat: "国内", probe: "perfops1.byteperf.com",    via: "header:x-request-ip" },
  { label: "腾讯",       cat: "国内", probe: "r.inews.qq.com",           via: "jsonp" },
  { label: "Cloudflare 中国网络", cat: "国内", probe: "perfops.cloudflareperf.com", via: "trace" },
  { label: "www.qualcomm.cn", cat: "国内", probe: "www.qualcomm.cn",     via: "trace" },
  { label: "www.cloudflare.com", cat: "国际", probe: "ip.skk.moe",       via: "trace" },
  { label: "discord.com", cat: "国际", probe: "gateway.discord.gg",      via: "trace" },
  { label: "www.visa.com", cat: "国际", probe: "www.visa.com",           via: "trace" },
  { label: "x.com", cat: "国际", probe: "x.com",                         via: "trace" },
  { label: "medium.com", cat: "国际", probe: "medium.com",               via: "trace" },
  { label: "chatgpt.com", cat: "AI", probe: "chatgpt.com",               via: "trace" },
  { label: "sora.com", cat: "AI", probe: "sora.com",                     via: "trace" },
  { label: "openai.com", cat: "AI", probe: "openai.com",                 via: "trace" },
  { label: "claude.ai", cat: "AI", probe: "claude.ai",                   via: "trace" },
  { label: "grok.com", cat: "AI", probe: "grok.com",                     via: "trace" },
  { label: "anthropic.com", cat: "AI", probe: "anthropic.com",           via: "trace" },
  { label: "www.perplexity.ai", cat: "AI", probe: "www.perplexity.ai",   via: "trace" },
  { label: "e-hentai.org", cat: "NSFW", probe: "e-hentai.org",           via: "trace" },
  { label: "missav.ws", cat: "NSFW", probe: "missav.ws",                 via: "trace" },
  { label: "missav.ai", cat: "NSFW", probe: "missav.ai",                 via: "trace" },
  { label: "missav.live", cat: "NSFW", probe: "missav.live",             via: "trace" },
  { label: "hanime1.me", cat: "NSFW", probe: "hanime1.me",               via: "trace" },
  { label: "hanimeone.me", cat: "NSFW", probe: "hanimeone.me",           via: "trace" },
  { label: "hanime1.com", cat: "NSFW", probe: "hanime1.com",             via: "trace" },
  { label: "javchu.com", cat: "NSFW", probe: "javchu.com",               via: "trace" },
  { label: "av.jkforum.net", cat: "NSFW", probe: "av.jkforum.net",       via: "trace" },
  { label: "javdb.com", cat: "NSFW", probe: "javdb.com",                 via: "trace" },
  { label: "coinbase.com", cat: "Crypto", probe: "coinbase.com",         via: "trace" },
  { label: "www.okx.com", cat: "Crypto", probe: "www.okx.com",           via: "trace" },
  { label: "cdn.jsdelivr.net", cat: "Static", probe: "testingcf.jsdelivr.net", via: "trace" },
  { label: "cdnjs.cloudflare.com", cat: "Static", probe: "cdnjs.cloudflare.com", via: "trace" },
  { label: "cloudflaremirrors.com", cat: "Static", probe: "cloudflaremirrors.com", via: "trace" },
  { label: "registry.npmjs.org", cat: "Static", probe: "registry.npmjs.org", via: "trace" },
  { label: "kali.download", cat: "Static", probe: "kali.download",       via: "trace" },
  { label: "unpkg.com", cat: "Static", probe: "app.unpkg.com",           via: "trace" },
  { label: "crunchyroll.com", cat: "国际", probe: "crunchyroll.com",     via: "trace" },
  { label: "nodejs.org", cat: "国际", probe: "nodejs.org",               via: "trace" },
  { label: "gitlab.com", cat: "国际", probe: "gitlab.com",               via: "trace" },
  { label: "字节跳动 海外 1", cat: "国际", probe: "perfops.byte-test.com", via: "header:x-request-ip" },
  { label: "字节跳动 海外 2", cat: "国际", probe: "perfops2.byteperf.com", via: "header:x-request-ip" },
  { label: "字节跳动 海外 3", cat: "国际", probe: "perfops3.byteperf.com", via: "header:x-request-ip" },
];

const IPV4 = /\b(?:\d{1,3}\.){3}\d{1,3}\b/;

async function curl(url, extra = []) {
  try {
    const r = await execFile("curl", ["-sSL", "--max-time", String(TIMEOUT / 1000), "-D", "-", ...extra, url],
      { timeout: TIMEOUT + 2000, maxBuffer: 1 << 20 });
    return r.stdout;
  } catch (e) { return e.stdout ?? ""; }
}

function extractIp(raw, via) {
  if (via === "trace") return raw.match(/^ip=(.+)$/m)?.[1]?.trim() ?? null;
  if (via.startsWith("header:")) {
    const name = via.slice(7);
    return raw.match(new RegExp(`^${name}:\\s*(.+)$`, "im"))?.[1]?.trim() ?? null;
  }
  // JSONP: 回调包裹的 JSON；JSON: 直接 JSON（curl -D - 会带响应头）
  const body = raw.slice(raw.lastIndexOf("\r\n\r\n") + 4);
  const obj = body.match(/^[^(]*?\((.*)\)\s*;?\s*$/s)?.[1] ?? body;
  try {
    const j = JSON.parse(obj);
    return j.ip ?? j.content?.ip ?? j.data?.ip ?? j.ipAddr ?? null;
  } catch { return body.match(IPV4)?.[0] ?? null; }
}

async function probeIp(t) {
  let url;
  switch (t.probe) {
    case "dns-detect.alicdn.com":
      url = `https://${Date.now()}-${Math.random().toString(36).slice(2, 10)}.dns-detect.alicdn.com/api/detect/DescribeDNSLookup?cb=cb`;
      break;
    case "necaptcha.nosdn.127.net":
      url = "https://necaptcha.nosdn.127.net/ab7f4275c1744aa28e0a8f3a1c58c532.png";
      break;
    case "r.inews.qq.com":
      url = "https://r.inews.qq.com/api/ip2city?otype=jsonp&callback=cb";
      break;
    default:
      url = `https://${t.probe}/cdn-cgi/trace`;
      if (!t.via.startsWith("header:")) break;
      url = `https://${t.probe}/500b-bench.jpg`;
  }
  return extractIp(await curl(url), t.via);
}

async function geo(ip) {
  if (!ip || !IPV4.test(ip)) return "";
  const [a, b, c] = ip.split(".");
  const raw = await curl(`https://api.ip.sb/geoip/${a}.${b}.${c}.1`);
  try {
    const body = raw.slice(raw.lastIndexOf("\r\n\r\n") + 4);
    const j = JSON.parse(body);
    return [j.country, j.region, j.city, j.isp].filter(Boolean).join(" / ");
  } catch { return ""; }
}

async function runAll(onRow) {
  const rows = TARGETS.map((t) => ({ ...t, ip: null, place: "" }));
  await Promise.all(rows.map(async (r) => {
    try { r.ip = await probeIp(r); } catch { r.ip = null; }
    r.place = await geo(r.ip);
    onRow?.(r);
  }));
  return rows;
}

function printTable(rows) {
  const w = [24, 8, 22, 18, 46];
  const line = (cells) => cells.map((c, i) => String(c ?? "").slice(0, w[i]).padEnd(w[i])).join(" ");
  console.log("\n" + line(["Website", "类型", "出口 IP", "", "Geolocation"]));
  console.log("-".repeat(w.reduce((a, b) => a + b + 1, 0)));
  for (const r of rows) console.log(line([r.label, r.cat, r.ip ?? "未获取到 IP", "", r.place]));
  const ips = [...new Set(rows.map((r) => r.ip).filter(Boolean))];
  console.log("\n" + (ips.length > 1
    ? `检测到 ${ips.length} 个不同出口 IP：${ips.join(", ")} → 分流生效`
    : ips.length === 1 ? `所有网站同一出口 ${ips[0]} → 未分流` : "全部探测失败"));
}

async function main() {
  if (!process.argv.includes("--serve")) return printTable(await runAll());
  const page = `<!doctype html><meta charset=utf-8><title>网站分流测试</title>
<style>body{font-family:system-ui,sans-serif;margin:24px;background:#fff;color:#000}
table{border-collapse:collapse;width:100%}td,th{border:1px solid #ddd;padding:6px 10px;font-size:14px;text-align:left}
th{background:#f4f4f4}button{padding:8px 18px;font-size:15px;cursor:pointer}
.cat{color:#727272;font-size:12px}.pending{color:#999}</style>
<h1>网站分流测试</h1>
<p>查看访问不同网站时使用的出口 IP，用于测试 PAC 分流规则。探测方式同 <a href="https://ip.skk.moe/split-tunnel">ip.skk.moe/split-tunnel</a>。</p>
<p><button id=go onclick=go()>开始检测</button> <span id=status></span></p>
<table><thead><tr><th>Website</th><th>IP</th><th>Geolocation</th></tr></thead><tbody id=tb></tbody></table>
<script>
const esc=s=>String(s??"").replace(/[<>&"]/g,c=>({'<':'&lt;','>':'&gt;','&':'&amp;','"':'&quot;'}[c]));
let rows=[];
function render(){
  document.getElementById('tb').innerHTML=rows.map(r=>'<tr><td>'+esc(r.label)+' <span class=cat>'+esc(r.cat)+'</span></td><td>'+esc(r.ip||'未获取到 IP')+'</td><td>'+esc(r.place||'')+'</td></tr>').join('');
}
async function go(){
  document.getElementById('go').disabled=true;
  document.getElementById('status').textContent='检测中...';
  rows=await (await fetch('/api/run')).json(); render();
  document.getElementById('status').textContent='完成 · '+rows.filter(r=>r.ip).length+'/'+rows.length+' 个探针返回 IP · '+new Set(rows.map(r=>r.ip).filter(Boolean)).size+' 个出口';
  document.getElementById('go').disabled=false;
}
go();
</script>`;
  let running = null;
  http.createServer(async (req, res) => {
    const u = new URL(req.url, "http://ui");
    if (u.pathname === "/api/run") {
      if (!running) {
        running = runAll((r) => { /* 实时进度：当前整批结束前不逐条推送 */ })
          .finally(() => { setTimeout(() => { running = null; }, 1000); });
      }
      res.writeHead(200, { "content-type": "application/json" });
      return res.end(JSON.stringify(await running));
    }
    res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    return res.end(page);
  }).listen(UI_PORT, "127.0.0.1", () => console.log(`网站分流测试: http://127.0.0.1:${UI_PORT}/`));
}
main();
