# JavaScript版vnts的实现，cloudflare worker

#### [VNT](https://github.com/vnt-dev/vnt) 是一个简便高效的异地组网、内网穿透工具，源项目使用 Rust 实现。本项目使用 Cloudflare Worker + Durable Object 实现了 JavaScript 版本的 WebSocket [VNTS](https://github.com/vnt-dev/vnts) 服务端，支持网络中继转发，并转发 P2P 打洞信息。需要注意：Cloudflare 不向 Worker 暴露客户端源端口，服务端下发的 `public_port` 为 0；UDP P2P 仍可能通过客户端 STUN 端口成功，TCP P2P 通常不可用，可靠通信方式是 WebSocket 中继。具体区别见下文 P2P 说明。

#### 本项目由 <a href="https://deepwiki.com/lmq8267/vnts-cf"><img src="https://deepwiki.com/badge.svg" alt="Ask DeepWiki"></a> 搓出来，已知问题是不能使用 `-W` 服务端加密 参数，其他暂未发现，可以测试反馈或帮忙修复优化！

> **注意：本项目仅供学习交流使用**

## 本地测试

```
# git clone
cd vnts-cf
sudo docker build -t vnts-cf .

sudo docker run --rm -it -p 29872:8787 -v $(pwd):/app -v /app/node_modules vnts-cf
```

vnt客户端采用 `-s ws://ip:29872/vnt` 连接

## CF部署

### 方式一：一键部署（不用 Fork）

点击下面的按钮，Cloudflare 会直接导入当前仓库，并按仓库里的 `wrangler.toml` 执行 `wrangler deploy`：

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/lmq8267/vnts-cf)

- 首次使用需要授权 Cloudflare 访问 GitHub 仓库；
- 首次部署会按 `wrangler.toml` 里的 `[[migrations]]` 创建 Durable Object（SQLite 后端）；
- 这种方式直接使用仓库里的 `wrangler.toml` 变量。需要自定义 `WHITE_TOKEN`、`PEER_LIST_MODE`、`GATEWAY` 等配置时，建议用方式二 Fork 后修改再部署，避免以后同步上游时覆盖配置；
- 如果你已经 Fork，把按钮链接里的 `https://github.com/lmq8267/vnts-cf` 换成你自己的仓库地址即可。

### 方式二：Fork 后连接（适合自定义配置）

1.fork此仓库

2.登录[Cloudflare Dashboard](https://dash.cloudflare.com)

3.进入 Workers & Pages → 创建应用程序（Create Application） →  Workers →  链接到github仓库 选择你刚刚fork的仓库，直接部署

4.绑定自定义域名：打开 Worker 设置 → Triggers(域和路由) → 添加 → Custom Domains(自定义域名)，添加你的域名并保存。

5.vnt客户端采用 `-s wss://域名/vnt` 连接

部署完成后都可以在 Worker 设置 → Triggers 绑定自定义域名；未绑定时可先用 `wss://<worker名>.<你的workers.dev子域>.workers.dev/vnt` 测试。注意：`workers.dev` 在部分网络可能无法解析或连接，只适合测试；正式使用请绑定自定义域名，排查方法见下文“部分网络无法连接 Cloudflare”。

**测试服务是否正常 `http://域名/test`**

页面会显示 `DO机房位置`，来源是 DO 内部访问 `cloudflare.com/cdn-cgi/trace` 得到的出口机房（如 `HKG`），可作为 `LOCATION_HINT` 是否生效的近似参考；它不是 Cloudflare 官方的 DO 位置查询接口。

<img width="547" height="478" alt="图片" src="https://github.com/user-attachments/assets/559db0f5-8683-45ba-ab78-8c9cc562dc8f" />

**查看设备连接状态 `http://域名/room`**

设备列表新增 `接入机房` 列：客户端行显示客户端连接的 Cloudflare 边缘机房（如 `HKG`），网关行显示服务端 DO 的出口机房；鼠标悬停可看完整的出口 IP 地区（如 `中国 · Guangdong · Shenzhen`）。它不是客户端真实所在地，走代理或 VPN 时只代表出口 IP 的地区。

<img width="1227" height="338" alt="图片" src="https://github.com/user-attachments/assets/7ee7e4b6-9622-4ed0-98bb-d90e5fd5778c" />

**查看访问CF里的运行日志 `http://域名/log`** 需要设置 `LOG_PASSWORD` 才能开放

<img width="1284" height="375" alt="image" src="https://github.com/user-attachments/assets/ad855b2f-1982-4cce-b8aa-4173aabc71ab" />


## 部分网络无法连接 Cloudflare

如果客户端在 A 网络能连、B 网络连不上，通常不是 Worker 代码问题，而是 B 网络到 Cloudflare 的 DNS、链路或网络策略问题。常见现象：

- `vnt-cli` 一直停在连接/注册，日志出现 `DNS query failed`、连接超时或 TLS 握手失败；
- `https://域名/test` 打不开，但换手机热点可以；
- `workers.dev` 域名无法解析或连接，自定义域名正常。

### 常见原因

1. `workers.dev` 在部分网络（尤其中国大陆部分运营商、公司或校园网络）可能被污染、限速或无法连接；它只适合测试，不适合作为长期入口。
2. 本地 DNS 被污染或劫持，域名解析到错误 IP。
3. 网络封锁了 Cloudflare 的 IP 段、443 端口、WebSocket 或 SNI；这种情况换域名也可能无效。
4. 本机 IPv6 不通，但域名优先解析到 AAAA；或者反过来。
5. 公司、酒店、校园网要求代理或拦截长连接；VNT 客户端的 `--no-proxy` 是点对网参数，不是 HTTP 代理。
6. 自定义域名证书未就绪，或客户端 URL/`WS_PATH` 写错。

### 排查顺序

1. **绑定自定义域名（首选）**：Worker → Triggers → Custom Domains 绑定自己的域名，客户端使用 `wss://你的域名/vnt`。不要长期依赖 `wss://xxx.workers.dev/vnt`。确认 DNS 记录是橙云代理，并等自定义域名证书签发完成。
2. **换 DNS 解析**：客户端支持 `--dns`，例如：
   ```
   vnt-cli -s wss://你的域名/vnt --dns 223.5.5.5:53 ...
   ```
   也可以使用 `119.29.29.29:53`。先确认域名解析结果正常，不是污染地址。
   如果只是 DNS 污染，可临时在本机 hosts 把域名指向一个可用的 Cloudflare IPv4 做验证（Windows：`C:\Windows\System32\drivers\etc\hosts`，Linux/macOS：`/etc/hosts`）：
   ```
   <Cloudflare IPv4>  你的域名
   ```
   也可以先用 `curl --resolve 你的域名:443:<Cloudflare IPv4> https://你的域名/test` 验证，再决定是否改 hosts。hosts 只改本地解析，不改 SNI，不能绕过 IP 段或 SNI 封锁；Cloudflare IP 会变化，验证完请撤销，不要长期写死或写进客户端配置。系统若优先 IPv6，hosts 只加 A 记录不一定能强制 IPv4，可用 `curl -4` 对照或检查系统 IPv6 设置。
3. **分协议测试**：在故障网络执行：
   ```
   curl -v https://你的域名/test
   curl -4 -v https://你的域名/test
   curl -6 -v https://你的域名/test
   ```
   `/test` 都打不开，说明是网络到 Cloudflare 的问题，不是 VNT 握手或 Durable Object 的问题。
4. **换网络对照**：用手机热点或其他宽带测试。热点能通、原网络不通，基本可以确定是原网络的限制。
5. **检查路径和证书**：确认 `WS_PATH`（默认 `vnt`）与 URL 一致，即 `wss://域名/vnt`；证书未生效时先等待，或直接用 `/test` 验证。
6. **MTU 只影响连上后的数据**：如果握手能成功但大包不通，再尝试 `-u 1280` 调小虚拟 MTU；连接服务器阶段失败优先查 DNS、TLS 和网络封锁。

### 能打开 /test 但客户端连不上

`/test` 只是普通 HTTPS GET，WebSocket 还需要 HTTP/1.1 Upgrade，两者被网络/防火墙处理的方式可能不同。按下面顺序查：

1. 先测 WebSocket 握手本身：
   ```bash
   curl -i -N --http1.1 --max-time 8 \
     -H "Connection: Upgrade" \
     -H "Upgrade: websocket" \
     -H "Sec-WebSocket-Version: 13" \
     -H "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==" \
     https://你的域名/vnt
   ```
   - `101 Switching Protocols`：Cloudflare/Worker 的 WebSocket 正常，问题在客户端配置、IPv6、TLS 或本地代理；
   - `400`：`Upgrade` 头或路径不对，也可能是代理改写了握手；
   - `404`：`WS_PATH` 与客户端 URL 不一致；
   - `403`：Cloudflare WAF、Access 或防火墙拦截了 `/vnt`；
   - 超时：该网络到 Cloudflare 的 WebSocket/HTTP1.1 被阻断。
2. **对照 IPv4/IPv6**：分别用 `curl -4` 和 `curl -6` 执行上面的握手。浏览器打开 `/test` 可能走 IPv4，而客户端优先走了不通的 IPv6。
3. **检查 `WS_PATH` 和路由**：默认 `WS_PATH` 是 `vnt`，客户端应使用 `wss://域名/vnt`；如果改过 `WS_PATH` 就必须同步改 URL。`/test` 不受 `WS_PATH` 影响，所以会出现“test 能开，VNT 连不上”。如果用的是 Workers Routes 而不是 Custom Domain，还要确认路由模式覆盖 `/vnt*` 或全部路径；只配置 `/test*` 也会出现同样现象。
4. **检查客户端日志**：`DNS query failed`、TLS 握手失败、`Expected WebSocket upgrade`、404/403、连接超时，分别对应 DNS、证书、路径/请求头、WAF、网络问题。
5. **确认 Worker 是否收到请求**：打开 `/log` 或使用 `wrangler tail`；没有请求说明卡在 Cloudflare 之前，有请求但状态异常就看返回码。
6. **换网络对照**：公司、校园网或代理可能允许普通 HTTPS，但拦截 WebSocket Upgrade；用手机热点测试即可区分。

### 确认是网络封锁 Cloudflare 时

- 换自定义域名也无法解决 Cloudflare IP 段或 SNI 被封锁的问题；本项目服务端无法绕过网络侧封锁。
- 可以改用该网络能直连的 VPS 自建 Vnts（TCP/UDP 或 WSS 反向代理），或换一个可访问的中继服务。
- 不要在客户端或配置里硬编码 Cloudflare IP：IP 会变化，而且不能解决 SNI 封锁。
- Cloudflare 免费版不保证所有地区、所有运营商都稳定；中国大陆网络的可用性与套餐、备案等情况有关。

## P2P、public_port 与 public_tcp_port

Cloudflare Worker 在边缘终止 WebSocket，Worker 拿不到客户端的 TCP 源端口；请求头和 `request.cf` 里也没有源端口字段。因此本项目下发的 `public_port` 只能是 `0`，WSS 客户端也不会把注册响应里的 `public_port` 写进 `public_tcp_port`（标准客户端只在 `route_key.protocol().is_tcp()` 时更新，WSS 不满足）。

这会影响两类 P2P：

- **UDP P2P**：客户端自己通过 STUN 得到 `public_ports`，再通过服务端转发 `PunchRequest`/`PunchResponse` 交换给对端；CF 只做信令转发。UDP 打洞是否成功取决于双方 NAT，CF 不阻塞这条路。
- **TCP P2P**：需要知道对端 NAT 映射后的公网 TCP 端口。`public_tcp_port` 为 0 时，客户端会跳过“公网 IP + 正确公网 TCP 端口”的尝试，只尝试对端本地 TCP 地址，以及“公网 IP + 对端本地 `tcp_port`”，跨 NAT 通常失败。日志里会看到 `tcp_channel 连接失败`，以及 `tcp-p2p` 临时路由的 `rt: 9999` 超时；这不代表 UDP P2P 或中继失败。

服务端没有可靠办法补这个值；不要用 UDP 端口或对端本地端口冒充 `public_tcp_port`。客户端侧可以这样处理：

- 只需要稳定通信：保持 `DISABLE_RELAY = "0"`，用中继；
- 想避免 TCP 打洞噪音：客户端加 `--punch ipv4-udp`，只用 UDP P2P；
- 需要 TCP P2P：让路由器把客户端的固定 `--ports` 映射到相同公网端口（UPnP/PCP 或手动端口转发），或改用有公网 TCP 监听能力的 Vnts 服务端；CF Worker 的 WSS 架构无法自动获取客户端 TCP 源端口。

## 仅 P2P 模式

在 `wrangler.toml` 的 `[vars]` 中找到配置：
- `DISABLE_RELAY`: `"1"` 开启仅 P2P 直连模式，默认 `"0"`

注意：Cloudflare 不暴露客户端源端口，`public_port`/`public_tcp_port` 为 0。UDP P2P 可能成功，TCP P2P 在 CF 下通常不可用（原因见上一节）。开启仅 P2P 前请先确认 UDP 打洞成功；如果客户端只允许 TCP P2P，会完全不通。需要稳定通信时请保持 `"0"` 使用中继。

## 开启Token白名单

在 `wrangler.toml` 的 `[vars]` 中找到配置：
- `WHITE_TOKEN`: `"token1,token2,token3"` 填写对应的token即可开启，多个token用逗号分隔，默认 `""` 留空任何token都可以连接注册使用

## 设备数量、免费额度与 PEER_LIST_MODE

VNT 客户端每 3 秒发送一次心跳；当它知道同 token 下其他设备时，还会给设备列表里每个在线设备分别发心跳。因此单个 token 内 N 台设备会产生约 O(N²) 条中继消息。

Cloudflare 免费版 Durable Object 的额度是每天 100,000 请求，入站 WebSocket 消息按 20:1 折算。按 100 台设备全天在线、忽略业务数据流量估算：

- `PEER_LIST_MODE = "all"`（默认）：设备间心跳会在几分钟内打满免费额度，随后表现为掉线、重连、延迟升高；
- `PEER_LIST_MODE = "gateway"`：只下发网关，不再产生设备间心跳，免费额度约可支撑 69 台设备全天在线；100 台全天在线建议使用付费计划，或限制每天在线时长。

在 `wrangler.toml` 的 `[vars]` 中找到配置：

- `PEER_LIST_MODE`: `"all"` 下发同 token 所有设备（默认，客户端能看到设备列表）；`"gateway"` 只下发网关，客户端看不到其他设备列表，但中继通信不受影响。修改后需要重新部署，并让客户端重新连接或重启后生效。
- 设备很多时建议拆成多个较小的 token，而不是单个大 token：心跳量按每个 token 内部计算，多个小 token 的总消息量远低于一个大 token。
- 多 token 默认共用同一个 Durable Object（`room=default`），共享每日请求额度；跨 token 数据已经隔离，但一个 token 的负载会影响其他 token。

## 开启CF日志

在 `wrangler.toml` 的 `[vars]` 中找到配置：
- `LOG_PASSWORD`: `"password"` 设置密码即可开启，默认 `""` 留空不开启，注意：开启日志会消耗免费额度，日常使用请勿开启！


## 免责声明

本项目仅供学习交流使用，请勿用于任何商业用途或非法用途。使用本项目代码所产生的任何后果，均由使用者自行承担。作者不对使用本项目代码可能引起的任何直接或间接损害负责。
