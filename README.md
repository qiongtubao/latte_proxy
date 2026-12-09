# latte_proxy

本机 HTTP/HTTPS 代理：从 `http://pac.cn1.global.ctrip.com/proxy.pac` 拉取 PAC 并求值，对每个请求按 PAC 规则直连或转发到公司上游代理。

- 监听 `127.0.0.1:3128`（可用 `PORT` 覆盖），管理页 `http://127.0.0.1:3130/`（`ADMIN_PORT` 覆盖）
- 管理页 `http://127.0.0.1:3130/`：查看每次请求的发送/返回内容与响应头；按行删除、清空、自动刷新、记录开关（关闭后不再记录新请求）
- 支持普通 HTTP 与 HTTPS CONNECT 隧道；MITM 解密默认关闭（`MITM=1` 开启，需信任 `~/.pac-proxy-mitm/ca.crt`）。关闭时 HTTPS 只能看到 CONNECT 隧道信息，看不到明文内容
- 管理页自身请求不记入日志

PAC 地址等配置放在 `config.json`（`pacUrl`；可选 `port` / `adminPort` / `refreshMs`），代码不内置 PAC URL。启动时直接带参数指定配置文件：`node pacproxy.mjs /path/to/other.json`（不带则用脚本同目录 `config.json`）。PAC 地址每次刷新（默认 5 分钟）都会重读配置，改动 `pacUrl` 无需重启。端口等仍可用环境变量 `PORT` / `ADMIN_PORT` / `MITM` / `DEBUG` 覆盖。

自启动：`systemctl --user status pacproxy.service`（ExecStart 指向本目录的 `pacproxy.mjs`）。

测试：`node pactest.mjs`（CLI 输出表格）；`node pactest.mjs --serve` 启动本地页面 `http://127.0.0.1:3131/`，点"开始检测"查看各网站出口 IP 与归属地。复刻 `https://ip.skk.moe/split-tunnel` 的网站列表与探针方式（`/cdn-cgi/trace`、JSONP、响应头），验证 PAC 分流是否生效。
