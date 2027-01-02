# ArgoX-nd

纯 Xray 内核、无面板的 Argo（Cloudflare Tunnel）节点一键脚本。

- WS 早期数据 `ed=2048`（maxEarlyData 2048）；XHTTP `packet-up` 模式（经 Tunnel/CDN 最兼容，`auto` 的 stream-up 流式 POST 会被 Cloudflare 缓冲）+ padding `xPaddingBytes: 100-1000` + `noSSEHeader`，BBR 默认开启（BBR_MODE=off 可关），cloudflared 协议可选 http2（默认，稳定）/ quic
- 优选地址：server 默认 cloudflare.182682.xyz:443（可改），备用 www.shopify.com:443 生成第二组节点（-优选2），SNI/Host 仍为隧道域名
- 节点：VLESS+WebSocket / VLESS+XHTTP，可单选或全选，只监听 127.0.0.1 本地端口，经 Cloudflare Tunnel 暴露，客户端连域名 443 + TLS
- 不需要证书、不需要 REALITY/Hy2，节点端口不对外开放，不用放行安全组
- 出口默认 warp-masque（询问可选直连，脚本直连 Cloudflare 注册 WARP 设备，注册复用存 /etc/argo-node/warp-reg.json，失败回退直连并警告），完整 9 条路由（语音/STUN 与兜底走 warp），Geodata 每天 04:00 自动更新
- 内置订阅短链服务：本地端口 + 自定义路径，v2rayN / Clash 两条，同样经 Tunnel 路由暴露，装完打印二维码；未知路径返回空 404，Server 头伪装 nginx
- 隧道两种模式：固定隧道（自有域名；给 CF API token 全自动：本机已有 cloudflared 在跑则复用已有 Tunnel，只合并 Argo 路由并保留原有路由、DNS 指向已有 Tunnel，不新建不重注册；没有才建 Tunnel + 路径路由 + CNAME + 注册 cloudflared。不给 API token 则手动模式，本机已有 Tunnel 时也不重注册）/ 临时隧道（trycloudflare quick tunnel，不用域名和 token，随机域名，本地路径分流代理转发 WS/XHTTP/订阅；服务重启域名会变，链接作废需重跑）
- 安装成功后自动清理残余：/tmp 临时/下载文件、/root 与 /tmp 的 wget 副本（*.sh.1 等）、wget 副本等残余（不删其他项目的备份目录）；汇总、Clash 配置、证书、配置不动

## 使用

固定隧道全自动：先在 Cloudflare 建 API token（权限 Zone Read + DNS Edit + Tunnel Edit），脚本询问时填入（隐藏输入，不记录不打印），Zone/Account ID 自动推导。脚本先检测本机是否已有 cloudflared 服务在跑：有则复用已有 Tunnel（不新建、不重注册 cloudflared，只把 WS/XHTTP/订阅路径合并进已有 Tunnel 的 ingress 并保留原有路由，节点域名 CNAME 指向已有 Tunnel；已有 Tunnel 为本地管理或查不到时不覆盖，回退手动清单）；没有才新建 Tunnel（名默认 `ArgoX-nd-<节点域名>`）并注册。任一步失败回退手动清单。

手动模式：先在 Cloudflare Zero Trust 面板建好 Tunnel，拿到 token，API token 处回车跳过再填 Tunnel token。

然后：

```bash
curl -fsSL https://raw.githubusercontent.com/hello-y4/ArgoX-nd/main/install-argo-node.sh -o /tmp/install-argo-node.sh && sudo bash /tmp/install-argo-node.sh
```

交互输入，每项回车用默认值。重跑默认全新安装，凭据重新生成，旧链接作废。首菜单含系统更新 / 安装 BBR / 安装节点 / 卸载节点 / 系统重启（确认后 reboot）。

临时隧道模式不用面板操作，装完直接用打印的 trycloudflare 域名链接/二维码。

固定隧道全自动成功（新建或复用已有 Tunnel）则路由与 CNAME 已写入，无需面板操作。手动模式（或全自动失败回退）装完按脚本打印的清单，在面板给 Tunnel 逐条加公共主机名路由（同一域名，靠路径分流），并给节点域名加橙云 CNAME 指向 `<Tunnel ID>.cfargotunnel.com`：

- 节点域名 + WS 路径 -> `http://localhost:10001`
- 节点域名 + XHTTP 路径 -> `http://localhost:10002`
- 节点域名 + v2rayN 订阅路径 -> `http://localhost:10003`
- 节点域名 + Clash 订阅路径 -> `http://localhost:10003`

域名不要加 Access（客户端过不了登录），靠随机路径 + UUID 保护。

汇总写 `/usr/ArgoX-nd-summary.txt`，Clash 配置写 `/usr/ArgoX-nd-clash.yaml`。

## 卸载

```bash
curl -fsSL https://raw.githubusercontent.com/hello-y4/ArgoX-nd/main/uninstall.sh -o /tmp/uninstall.sh && sudo bash /tmp/uninstall.sh
```

列清单确认后删除服务和配置（只删脚本自己的 unit/BBR，安装前原有同名 unit 还原，复用 Tunnel 时保留 cloudflared）；面板里的 Tunnel 与路由自己删。

## 自检

```bash
bash install-argo-node.sh --self-test            # 配置/YAML/订阅服务/回滚行为，有 Xray/Mihomo 二进制时做内核校验
bash install-argo-node.sh --self-test-scenarios  # dry-run 矩阵 6 组 + 订阅本地 200/404/429 实测
bash install-argo-node.sh --self-test-warp       # WARP MASQUE 真实注册测试（测试设备不保存）
bash install-argo-node.sh --self-test-lifecycle  # 生命周期只读检查 + 真机清单
```

可选环境变量：`WARP_ENDPOINT`（WARP 端点 IP）。

