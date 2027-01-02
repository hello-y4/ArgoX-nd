#!/usr/bin/env bash
# =============================================================================
# Argo 节点一键脚本（ArgoX-nd，纯 Xray-core 无面板版）
#
#   节点：VLESS+WebSocket / VLESS+XHTTP，可单选或全选，只监听 127.0.0.1
#   本地端口，经 Cloudflare Tunnel（Argo）暴露，客户端连域名 443 + TLS。
#   不需要证书、不需要 REALITY/Hy2，节点端口不对外开放。
#   出口默认 warp-masque（可询问选直连；脚本直连 Cloudflare 注册 WARP
#   设备，注册复用存 /etc/argo-node/warp-reg.json，失败回退直连）；
#   完整路由 9 条，Geodata 每天 04:00 自动更新（Loyalsoldier）。
#   装完打印订阅：v2rayN 链接 + Clash/Mihomo 完整配置（含分流规则），
#   并内置订阅短链服务（本地端口，同样经 Tunnel 路由暴露）。
#   汇总写 /usr/ArgoX-nd-summary.txt（600），
#   Clash 配置写 /usr/ArgoX-nd-clash.yaml。
#
# 用法：
#   sudo bash install-argo-node.sh            # 交互输入
#   sudo bash install-argo-node.sh --dry-run  # 只打印计划
#   bash install-argo-node.sh --self-test     # 本地自检（需 jq）
#   bash install-argo-node.sh --self-test-scenarios  # dry-run 矩阵 + 订阅本地实测
#
# 环境变量：
#   CF_PROTOCOL   cloudflared 协议 quic | http2，默认 http2
#   TUNNEL_MODE   fixed | quick，默认 fixed（quick=临时隧道 trycloudflare，
#                 不用域名/token，域名随机生成，服务重启会变）
#   DOMAIN        节点域名（固定模式必填，Tunnel 公共主机名）
#   DISPATCH_PORT 临时模式路径分流端口，默认 10000（只监听 127.0.0.1）
#   CF_API_TOKEN  固定模式全自动（隐藏输入，不记录不打印；权限 Zone Read
#                 + DNS Edit + Tunnel Edit；回车跳过则手动建 Tunnel）
#   CF_ACCOUNT_ID / CF_ZONE_ID  可选，不填由 token 查域名自动推导
#   TUNNEL_NAME   全自动建的 Tunnel 名，默认 ArgoX-nd-<节点域名>
#   TUNNEL_TOKEN  手动模式的 Tunnel token（隐藏输入；不填则跳过 cloudflared
#                 注册，自己装好后脚本打印的路由照样能用）
#   NODE_MODE     both | ws | xhttp，默认 both（菜单可选单节点）
#   WS_PORT       WS 本地端口，默认 10001（只监听 127.0.0.1）
#   XHTTP_PORT    XHTTP 本地端口，默认 10002（只监听 127.0.0.1）
#   WS_PATH       WS 路径（默认随机 16 位，可预设）
#   XHTTP_PATH    XHTTP 路径（默认随机 16 位，可预设）
#   WARP_MODE     出口 warp-masque | direct（直连），默认 warp-masque
#   ROUTING_MODE  full | none，默认 full
#   XRAY_VERSION  默认 latest，可填 v26.12.22
#   SUB_MODE      订阅短链服务 on | off，默认 on
#   BBR_MODE      BBR on | off，默认 on
#   SUB_PORT      订阅本地端口，默认 10003
#   SUB_PATH      v2rayN 短链路径（自定义 / 回车随机 16 位）
#   CLASH_SUB_PATH Clash 短链路径（自定义 / 回车默认 <SUB_PATH>-clash）
#   ASSUME_YES    1 = 跳过确认
#
# 固定模式给了 CF API token 就全自动：本机已有 cloudflared 在跑则复用
# 已有 Tunnel（不新建、不重注册，只把 Argo 路由合并进其 ingress 并保留
# 原有路由，DNS 指向已有 Tunnel）；没有才建 Tunnel + 路径路由 + CNAME +
# 注册 cloudflared。任一步失败回退手动，装完打印路由清单照着填。
#
# 供应链校验边界（不夸大）：系统包走 apt 发行版签名校验；Xray 的
# .dgst、Geodata 的 .sha256sum、cloudflared release 说明里的 SHA256
# 都与安装包来自同一发布渠道，只能证明下载完整性/防损坏与防传输篡改，
# 不是独立签名、不能独立证明发布者身份（上游未提供可离线验证的独立
# 签名材料时不编造）。HTTPS 证书校验不关闭；校验和不匹配一律停装。
# =============================================================================
set -Eeuo pipefail

SCRIPT_VERSION="0.3.29"
DRY_RUN=0
SELF_TEST=0
SELF_TEST_WARP=0
SELF_TEST_SCENARIOS=0
SELF_TEST_LIFECYCLE=0
for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=1 ;;
    --self-test) SELF_TEST=1 ;;
    --self-test-warp) SELF_TEST_WARP=1 ;;
    --self-test-scenarios) SELF_TEST_SCENARIOS=1 ;;
    --self-test-lifecycle) SELF_TEST_LIFECYCLE=1 ;;
    -h|--help) sed -n '2,49p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "未知参数: $arg（--help 查看用法）" >&2; exit 2 ;;
  esac
done

# ---------- 工具函数（日志 / 界面 / 随机数） ----------
log()  { printf '\033[1;32m[+]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[!]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[x]\033[0m %s\n' "$*" >&2; exit 1; }
valid_domain() { # 逐 label 校验：不以连字符开头/结尾、单 label 1-63、总长<=253、TLD 纯字母>=2
  local d="$1" label
  [[ -n "$d" && ${#d} -le 253 && "$d" == *.* && "$d" != .* && "$d" != *. && "$d" != *".."* ]] || return 1
  local -a labels=()
  IFS='.' read -ra labels <<<"$d"
  (( ${#labels[@]} >= 2 )) || return 1
  for label in "${labels[@]}"; do
    [[ "$label" =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$ ]] || return 1
  done
  [[ "${labels[-1]}" =~ ^[A-Za-z]{2,}$ ]]
}
# EXIT 统一回滚状态：die/ERR/INT/TERM 都经 EXIT；成功或正常取消不回滚，防重复
INSTALL_ROLLBACK_ARMED=0
INSTALL_SUCCEEDED=0
INSTALL_ROLLBACK_DONE=0
INSTALL_ERROR_LINE=""

# 安装成功后清理残余：临时目录/下载文件、wget 副本、旧备份目录（不动汇总/Clash/证书/配置）
cleanup_residuals() {
  # rm -rf 只允许 mktemp 临时目录（/tmp/tmp.*），防变量污染误删
  if [[ "${TMPDIR_WORK:-}" == /tmp/tmp.* && -d "$TMPDIR_WORK" ]]; then rm -rf "$TMPDIR_WORK"; fi
  # 只清本进程 mktemp 记录的临时目录，不按通配名猜所有权
  log "已清理残余临时文件"
}

# 交互界面配色（非终端输出时自动关闭，不污染日志）
if [[ -t 1 ]]; then
  C_RESET=$'\033[0m' C_BOLD=$'\033[1m' C_DIM=$'\033[2m'
  C_CYAN=$'\033[1;36m' C_GREEN=$'\033[1;32m' C_YELLOW=$'\033[1;33m' C_RED=$'\033[1;31m'
else
  C_RESET="" C_BOLD="" C_DIM="" C_CYAN="" C_GREEN="" C_YELLOW="" C_RED=""
fi
ui_line()  { printf '%s━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━%s\n' "$C_CYAN" "$C_RESET"; }
ui_title() { printf '\n'; ui_line; printf '  %s%s%s%s\n' "$C_BOLD" "$C_CYAN" "$1" "$C_RESET"; ui_line; }
ui_ask() { printf '  %s›%s %s%s%s%s' "$C_GREEN" "$C_RESET" "$C_BOLD" "$C_CYAN" "$1" "$C_RESET"; }
ui_opt() { # $1=编号 $2=标题 $3=说明 $4=徽标(可空) $5=编号颜色(默认黄)
  printf '  %s[%s]%s %s%s%s%s' "${5:-$C_CYAN}" "$1" "$C_RESET" "$C_BOLD" "${5:-}" "$2" "$C_RESET"
  [[ -n "${4:-}" ]] && printf ' %s（%s）%s' "$C_GREEN" "$4" "$C_RESET"
  printf '\n'
  if [[ -n "${3:-}" ]]; then printf '      %s%s%s\n' "$C_DIM" "$3" "$C_RESET"; fi
  return 0
}

rand_alnum() { # $1=长度（/dev/urandom，路径当凭据用不能用 RANDOM）
  local chars="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789" out="" b
  for b in $(od -An -N"$1" -tu1 /dev/urandom); do out+="${chars:b%62:1}"; done
  printf '%s' "$out"
}
rand_hex() { od -An -N"$1" -tx1 /dev/urandom | tr -d ' \n'; }

INSTALL_DIR="/usr/local/argo-node"
CONFIG_DIR="/etc/argo-node"
SUMMARY="/usr/ArgoX-nd-summary.txt"
CLASH_FILE="/usr/ArgoX-nd-clash.yaml"

# ---------- 配置生成（self-test 与正式运行共用，依赖全局变量） ----------
build_routing_rules() { # $1=出口标签 warp-masque|direct
  jq -n --arg exit "$1" '
  [
    {type: "field", comment: "拦截53,853端口",
     ip: ["geoip:cn"], port: "53,853", network: "tcp,udp",
     outboundTag: "blocked"},
    {type: "field", comment: "拦截国内DNS",
     domain: ["geosite:category-httpdns-cn"], outboundTag: "blocked"},
    {type: "field", comment: "拦截私有 IP",
     ip: ["geoip:private"], outboundTag: "blocked"},
    {type: "field", comment: "拦截广告",
     domain: ["geosite:category-ads-all"], outboundTag: "blocked"},
    {type: "field", comment: "拦截 BT 下载",
     protocol: ["bittorrent"], outboundTag: "blocked"},
    {type: "field", comment: "国内域名直连",
     domain: ["geosite:cn", "regexp:.*\\.cn$"], outboundTag: "direct"},
    {type: "field", comment: "国内IP直连",
     ip: ["geoip:cn"], outboundTag: "direct"},
    {type: "field",
     comment: (if $exit == "warp-masque" then "语音/STUN 走 WARP" else "语音/STUN 直连" end),
     network: "udp", port: "3478,5349,19302-19309", outboundTag: $exit},
    {type: "field",
     comment: (if $exit == "warp-masque" then "兜底走 WARP" else "兜底直连" end),
     network: "tcp,udp", outboundTag: $exit}
  ]'
}

build_geodata_config() {
  jq -n '{
    cron: "0 4 * * *",
    assets: [
      {url: "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat",
       file: "geoip.dat"},
      {url: "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat",
       file: "geosite.dat"}
    ]
  }'
}


# 由 WARP 注册结果 JSON 生成 warp-masque 出站（$1=注册结果文件）
build_warp_outbound() {
  jq '
    (env.WARP_ENDPOINT // .endpoint // "162.159.198.2") as $ep
    | {
        tag: "warp-masque", protocol: "masque",
        settings: {address: $ep, port: 443,
                   remoteDNS: ["1.1.1.1", "2606:4700:4700::1111"]},
        streamSettings: {
          network: "masque", method: "masque", security: "tls",
          masqueSettings: {warp: {
            privateKey: .privateKey,
            publicKey: .publicKey,
            address: [.address[]
              | if contains("/") then .
                elif contains(":") then . + "/128" else . + "/32" end]
          }},
          tlsSettings: {serverName: "consumer-masque.cloudflareclient.com",
                        alpn: ["h3"], fingerprint: "chrome"}
        }
      }' "$1"
}

# 完整 Xray 配置。$1=warp 出站文件（可空）；出口标签由 EXIT_TAG 决定，
# 没有 warp 出站时 EXIT_TAG 必须是 direct，路由里不许出现 warp-masque。
# 入站只监听 127.0.0.1，TLS 在 Cloudflare 边缘终结，本地明文 HTTP。
build_xray_config() {
  local warp_file="${1:-}"
  local warp_json='[]'
  [[ -n "$warp_file" && -f "$warp_file" ]] && warp_json="[$(cat "$warp_file")]"
  jq -n \
    --arg uuid "$CLIENT_UUID" \
    --arg wsPath "/$WS_PATH" --arg xhttpPath "/$XHTTP_PATH" \
    --argjson wsPort "${WS_PORT:-10001}" --argjson xhttpPort "${XHTTP_PORT:-10002}" \
    --argjson needWs "${NEED_WS:-1}" --argjson needXhttp "${NEED_XHTTP:-1}" \
    --argjson warpOutbounds "$warp_json" \
    --argjson rules "$(build_routing_rules "$EXIT_TAG")" \
    --argjson geodata "$(build_geodata_config)" \
    --arg routingMode "$ROUTING_MODE" '
  {
    log: {loglevel: "warning"},
    inbounds: (
      (if $needWs == 1 then [{
        tag: "ws-in", listen: "127.0.0.1", port: $wsPort, protocol: "vless",
        settings: {clients: [{id: $uuid, flow: "", email: "user1"}],
                   decryption: "none"},
        streamSettings: {
          network: "ws", security: "none",
          wsSettings: {path: $wsPath, maxEarlyData: 2048}
        },
        sniffing: {enabled: true,
                   destOverride: ["http", "tls", "quic", "fakedns"],
                   metadataOnly: false, routeOnly: false}
      }] else [] end)
      + (if $needXhttp == 1 then [{
        tag: "xhttp-in", listen: "127.0.0.1", port: $xhttpPort, protocol: "vless",
        settings: {clients: [{id: $uuid, flow: "", email: "user1"}],
                   decryption: "none"},
        streamSettings: {
          network: "xhttp", security: "none",
          xhttpSettings: {path: $xhttpPath, host: "", mode: "packet-up", xPaddingBytes: "100-1000", noSSEHeader: true}
        },
        sniffing: {enabled: true,
                   destOverride: ["http", "tls", "quic", "fakedns"],
                   metadataOnly: false, routeOnly: false}
      }] else [] end)
    ),
    outbounds: (
      [{tag: "direct", protocol: "freedom"},
       {tag: "blocked", protocol: "blackhole"}]
      + $warpOutbounds
    ),
    routing: {
      domainStrategy: "IPIfNonMatch",
      rules: (if $routingMode == "full" then $rules
              else [$rules[-1]] end)
    }
  }
  + (if $routingMode == "full" then {geodata: $geodata} else {} end)'
}

# 优选地址：server 用优选域名，SNI/Host 仍为隧道域名
build_ws_link() { # $1=优选地址 $2=名称后缀
  printf 'vless://%s@%s:443?encryption=none&security=tls&sni=%s&fp=chrome&alpn=http%%2F1.1&type=ws&host=%s&path=%%2F%s%%3Fed%%3D2048#argo-ws%s' \
    "$CLIENT_UUID" "${1:-$PREFERRED_HOST}" "$DOMAIN" "$DOMAIN" "$WS_PATH" "${2:-}"
}
build_xhttp_link() { # $1=优选地址 $2=名称后缀
  printf 'vless://%s@%s:443?encryption=none&security=tls&sni=%s&fp=chrome&type=xhttp&host=%s&path=%%2F%s&mode=packet-up&extra=%%7B%%22xPaddingBytes%%22%%3A%%22100-1000%%22%%7D#argo-xhttp%s' \
    "$CLIENT_UUID" "${1:-$PREFERRED_HOST}" "$DOMAIN" "$DOMAIN" "$XHTTP_PATH" "${2:-}"
}

# Clash/Mihomo 完整配置：节点 + 分流规则（策略组 include-all 纳入节点）
build_clash_yaml() {
  echo "proxies:"
  for _pref in "$PREFERRED_HOST" "$PREFERRED_HOST2"; do
  [[ "$_pref" == "$PREFERRED_HOST2" && "$PREFERRED_HOST2" == "$PREFERRED_HOST" ]] && continue
  _sfx=""; [[ "$_pref" == "$PREFERRED_HOST2" ]] && _sfx="-优选2"
  if [[ "${NEED_WS:-1}" == 1 ]]; then
  cat <<EOF
  - name: "argo-ws$_sfx"
    type: vless
    server: $_pref
    port: 443
    uuid: $CLIENT_UUID
    encryption: none
    network: ws
    tls: true
    udp: true
    servername: $DOMAIN
    client-fingerprint: chrome
    alpn:
      - http/1.1
    ws-opts:
      path: /$WS_PATH?ed=2048
      max-early-data: 2048
      headers:
        Host: $DOMAIN
EOF
  fi
  if [[ "${NEED_XHTTP:-1}" == 1 ]]; then
  cat <<EOF
  - name: "argo-xhttp$_sfx"
    type: vless
    server: $_pref
    port: 443
    uuid: $CLIENT_UUID
    encryption: none
    network: xhttp
    tls: true
    udp: true
    servername: $DOMAIN
    client-fingerprint: chrome
    xhttp-opts:
      path: /$XHTTP_PATH
      host: $DOMAIN
      mode: packet-up
      x-padding-bytes: "100-1000"
EOF
  fi
  done
  echo
  cat <<'YAML'
# ============================================================
# Mihomo 规则配置（ArgoX-nd 脚本生成，节点在文件开头 proxies）
# 建议：使用 Mihomo / Clash.Meta 内核；旧版 Clash 不保证兼容
# ============================================================

# -------------------- 基础设置 --------------------
mixed-port: 7890
allow-lan: false
bind-address: 127.0.0.1
mode: rule
log-level: warning
ipv6: false
tcp-concurrent: true
unified-delay: true
keep-alive-idle: 600
keep-alive-interval: 30

# Geo 数据库
geodata-mode: true
geox-url:
  geoip: "https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geoip.dat"
  geosite: "https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geosite.dat"
geo-auto-update: true
geo-update-interval: 24

# -------------------- TUN（默认关闭，由客户端管理） --------------------
tun:
  enable: false
  stack: mixed
  dns-hijack:
    - "any:53"
    - "tcp://any:53"
  auto-route: true
  auto-detect-interface: true
  strict-route: true

# -------------------- 流量嗅探 --------------------
sniffer:
  enable: true
  force-dns-mapping: true
  parse-pure-ip: true
  override-destination: true
  sniff:
    HTTP:
      ports:
        - 80
        - 8080-8880
      override-destination: true
    TLS:
      ports:
        - 443
        - 8443
    QUIC:
      ports:
        - 443
        - 8443
  skip-domain:
    - "Mijia Cloud"
    - "+.push.apple.com"

# -------------------- 配置持久化 --------------------
profile:
  store-selected: true
  store-fake-ip: true

# -------------------- DNS 分流 --------------------
dns:
  enable: true
  listen: 127.0.0.1:1053
  ipv6: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-filter-mode: blacklist

  # 仅排除确实需要真实地址/本地解析的域名，避免大范围排除影响 Fake-IP
  fake-ip-filter:
    - "+.lan"
    - "+.local"
    - localhost
    - "+.localhost"
    - "geosite:private"
    - "time.*.com"
    - "ntp.*.com"
    - "*.pool.ntp.org"
    - captive.apple.com
    - www.msftconnecttest.com
    - dns.msftncsi.com

  # DNS 引导解析：必须使用 IP，避免 DoH 域名自身出现解析循环
  default-nameserver:
    - 223.5.5.5
    - 119.29.29.29

  # 默认及国内域名 DNS
  nameserver:
    - "https://dns.alidns.com/dns-query"
    - "https://doh.pub/dns-query"

  # 代理节点服务器域名解析，使用国内 DNS，避免节点域名解析依赖代理本身
  proxy-server-nameserver:
    - "https://dns.alidns.com/dns-query"
    - "https://doh.pub/dns-query"

  # 域名级 DNS 策略：优先级高于 nameserver / fallback
  nameserver-policy:
    "geosite:private":
      - system
    "geosite:cn":
      - "https://dns.alidns.com/dns-query"
      - "https://doh.pub/dns-query"
    "geosite:geolocation-!cn":
      - "https://1.1.1.1/dns-query#🚀 节点选择"
      - "https://8.8.8.8/dns-query#🚀 节点选择"

  # 国内 DNS 结果异常时的备用解析；海外域名已由上面的 policy 指定代理 DNS
  fallback:
    - "https://1.1.1.1/dns-query#🚀 节点选择"
    - "https://8.8.8.8/dns-query#🚀 节点选择"
  fallback-filter:
    geoip: true
    geoip-code: CN
    ipcidr:
      - 0.0.0.0/32
      - 127.0.0.1/32
      - 100.64.0.0/10
      - 240.0.0.0/4

# -------------------- 代理策略组 --------------------
proxy-groups:
  # 主选择组：自动、故障转移、手动三种方式
  - name: "🚀 节点选择"
    type: select
    proxies:
      - "♻️ 自动选择"
      - "⚡ 故障转移"
      - "🎯 手动选择"

  # 自动测速：只纳入实际节点，排除策略组及订阅信息节点
  - name: "♻️ 自动选择"
    type: url-test
    include-all: true
    exclude-filter: '(?i)^(?:🚀|♻️|⚡|🎯|🐟)|.*(?:direct|套餐|剩余|流量|过期|官网|重置).*'
    url: "https://www.gstatic.com/generate_204"
    interval: 600
    tolerance: 80
    lazy: true

  # 故障转移：按节点顺序选择可用节点
  - name: "⚡ 故障转移"
    type: fallback
    include-all: true
    exclude-filter: '(?i)^(?:🚀|♻️|⚡|🎯|🐟)|.*(?:direct|套餐|剩余|流量|过期|官网|重置).*'
    url: "https://www.gstatic.com/generate_204"
    interval: 600
    lazy: true

  # 手动选择：便于排查单个节点问题
  - name: "🎯 手动选择"
    type: select
    include-all: true
    exclude-filter: '(?i)^(?:🚀|♻️|⚡|🎯|🐟)|.*(?:direct|套餐|剩余|流量|过期|官网|重置).*'

  # 最终兜底：默认代理，也允许用户手动直连
  - name: "🐟 漏网之鱼"
    type: select
    proxies:
      - "🚀 节点选择"
      - DIRECT

# -------------------- 分流规则（自上而下匹配） --------------------
rules:
  # 私有网络优先直连
  - GEOSITE,private,DIRECT
  - GEOIP,private,DIRECT,no-resolve
  - IP-CIDR6,::1/128,DIRECT,no-resolve
  - IP-CIDR6,fc00::/7,DIRECT,no-resolve
  - IP-CIDR6,fe80::/10,DIRECT,no-resolve
  
  # WebRTC 常见 STUN/TURN 端口拦截；不能单独保证所有 WebRTC 变体均被阻断
  - AND,((NETWORK,UDP),(DST-PORT,3478)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,5349)),REJECT
  - AND,((NETWORK,UDP),(DST-PORT,19302-19309)),REJECT
  - AND,((NETWORK,TCP),(DST-PORT,3478)),REJECT
  - AND,((NETWORK,TCP),(DST-PORT,5349)),REJECT

  # 指定域名直连
  - DOMAIN-SUFFIX,apple.com,DIRECT
  - DOMAIN-SUFFIX,microsoft.com,DIRECT
  
  # 避免被国内规则集误判直连
  - DOMAIN-SUFFIX,browserleaks.com,🚀 节点选择
  

  # 国内域名 / 国内 IP 直连
  - GEOSITE,cn,DIRECT
  - GEOSITE,geolocation-cn,DIRECT
  - GEOSITE,category-ai-cn,DIRECT
  - GEOSITE,category-bank-cn,DIRECT
  - GEOIP,cn,DIRECT,no-resolve
  
  #阻断 UDP|端口443 
  - AND,((NETWORK,UDP),(DST-PORT,443)),REJECT

  # 国外 AI、常见受限站点及非中国区域走代理
  - GEOSITE,category-ai-!cn,🚀 节点选择
  - GEOSITE,gfw,🚀 节点选择
  - GEOSITE,geolocation-!cn,🚀 节点选择
  
  # 未命中规则的流量进入兜底组
  - MATCH,🐟 漏网之鱼
YAML
}

# 订阅短链服务（python3 标准库，只认两条精确路径，其余 404，不记访问日志）
# ---------- Tunnel ingress（固定模式全自动，同域名靠路径分流） ----------
# path 是正则：WS/订阅精确匹配，XHTTP 允许子路径（packet-up 带会话路径）。
build_argo_routes_json() { # 只输出 Argo 路由数组（不含 404 兜底）
  local sub_on=0; [[ "${SUB_MODE:-off}" == on ]] && sub_on=1
  jq -n --arg host "$DOMAIN" \
    --argjson need_ws "$NEED_WS" --arg ws_path "^/${WS_PATH}$" \
    --arg ws_svc "http://localhost:$WS_PORT" \
    --argjson need_xhttp "$NEED_XHTTP" --arg xh_path "^/${XHTTP_PATH}(/.*)?$" \
    --arg xh_svc "http://localhost:$XHTTP_PORT" \
    --argjson sub_on "$sub_on" --arg sub_path "^/${SUB_PATH:-}$" \
    --arg clash_path "^/${CLASH_SUB_PATH:-}$" \
    --arg sub_svc "http://localhost:${SUB_PORT:-10003}" \
    '((if $need_ws == 1 then [{hostname:$host, path:$ws_path, service:$ws_svc}] else [] end)
      + (if $need_xhttp == 1 then [{hostname:$host, path:$xh_path, service:$xh_svc}] else [] end)
      + (if $sub_on == 1 then [{hostname:$host, path:$clash_path, service:$sub_svc},
                                {hostname:$host, path:$sub_path, service:$sub_svc}] else [] end))'
}
build_ingress_json() {
  jq -n --argjson routes "$(build_argo_routes_json)" \
    '{config:{ingress:($routes + [{service:"http_status:404"}])}}'
}
# 把 Argo 路由合并进已有 Tunnel 的 ingress（stdin=已有 ingress 数组）：
# 保留原有路由；删同域名下旧 Argo 路由（同 path 或同本地端口，重跑随机
# 路径不残留）；新路由插在 404 兜底前，没有兜底则补一条。
merge_ingress_json() {
  jq --arg host "$DOMAIN" --argjson new "$(build_argo_routes_json)" '
    (if type == "array" then . else [] end) as $old
    | ($new | map(.path)) as $paths
    | ($new | map(.service)) as $svcs
    | ([$old[] | select((.hostname // "") == "" and ((.service // "") | startswith("http_status")))] | first // {service:"http_status:404"}) as $catchall
    | {config:{ingress:(
        [$old[] | select(
           (((.hostname // "") == "" and ((.service // "") | startswith("http_status"))) | not)
           and (((.hostname // "") == $host
                 and (((.path // "") | IN($paths[])) or ((.service // "") | IN($svcs[])))) | not))]
        + $new + [$catchall])}}'
}
# 检测本机是否已有 cloudflared 服务在跑，输出其 Tunnel ID（没有则空）。
# 依次从环境文件/配置文件/凭据 JSON/token 解码/日志里找 UUID，不打印 token。
detect_existing_tunnel_id() {
  systemctl is-active --quiet cloudflared 2>/dev/null || return 0
  local uuid_re='[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}'
  local f id tok
  for f in "$CONFIG_DIR/cloudflared.env" /etc/cloudflared/config.yml \
           /etc/cloudflared/config.yaml "$HOME/.cloudflared/config.yml" \
           "$HOME/.cloudflared/config.yaml"; do
    [[ -r "$f" ]] || continue
    id="$(grep -oiE "tunnel[[:space:]]*[:=][[:space:]]*$uuid_re" "$f" 2>/dev/null \
      | grep -oiE "$uuid_re" | head -1 || true)"
    [[ -n "$id" ]] && { printf '%s' "$id"; return 0; }
  done
  for f in /etc/cloudflared/*.json "$HOME"/.cloudflared/*.json; do
    [[ -r "$f" ]] || continue
    id="$(grep -oiE "\"TunnelID\"[[:space:]]*:[[:space:]]*\"$uuid_re\"" "$f" 2>/dev/null \
      | grep -oiE "$uuid_re" | head -1 || true)"
    [[ -n "$id" ]] && { printf '%s' "$id"; return 0; }
  done
  tok="$(grep -rhoE 'TUNNEL_TOKEN=[A-Za-z0-9+/=_-]+' \
           "$CONFIG_DIR/cloudflared.env" /etc/systemd/system/cloudflared.service 2>/dev/null \
         | head -1 | cut -d= -f2- || true)"
  if [[ -z "$tok" ]]; then
    tok="$(systemctl cat cloudflared 2>/dev/null \
      | grep -oE -- '--token[= ][A-Za-z0-9+/=_-]+' | head -1 | sed 's/^--token[= ]//' || true)"
  fi
  if [[ -n "$tok" ]]; then
    id="$(printf '%s' "$tok" | base64 -d 2>/dev/null | grep -oiE "$uuid_re" | head -1 || true)"
    [[ -n "$id" ]] && { printf '%s' "$id"; return 0; }
  fi
  journalctl -u cloudflared -n 200 --no-pager 2>/dev/null \
    | grep -oiE "(tunnelID|Tunnel ID)[= :]+$uuid_re" | grep -oiE "$uuid_re" | tail -1 || true
}

# 订阅服务专用低权限系统用户（无证书文件，只需组读订阅文件）
ensure_sub_user() {
  # 已有同名用户/组必须校验是系统账号：普通用户同名时拒绝借用其身份跑订阅
  if getent group argo-sub >/dev/null; then
    local _gid; _gid="$(getent group argo-sub | cut -d: -f3)"
    [[ "$_gid" =~ ^[0-9]+$ ]] && (( _gid < 1000 )) || die "已有 argo-sub 组不是系统组（gid=$_gid），拒绝使用，请改名或删除后重跑"
  else
    groupadd --system argo-sub
  fi
  if id -u argo-sub >/dev/null 2>&1; then
    local _uid _shell _home
    _uid="$(id -u argo-sub)"; _shell="$(getent passwd argo-sub | cut -d: -f7)"; _home="$(getent passwd argo-sub | cut -d: -f6)"
    [[ "$_uid" =~ ^[0-9]+$ ]] && (( _uid < 1000 )) || die "已有 argo-sub 用户不是系统用户（uid=$_uid），拒绝使用"
    case "$_shell" in */nologin|*/false) ;; *) die "已有 argo-sub 用户 shell=$_shell 不是 nologin/false，拒绝使用" ;; esac
    case "$_home" in /nonexistent|/var/empty|/usr/sbin|/bin|/sbin|"") ;; *) warn "argo-sub home=$_home 非典型系统账号，请确认是脚本创建的" ;; esac
    id -nG argo-sub | tr ' ' '\n' | grep -qx argo-sub || die "argo-sub 用户不在 argo-sub 组，拒绝使用"
  else
    local _shell=/usr/sbin/nologin
    [[ -x "$_shell" ]] || _shell=/bin/false
    useradd --system --gid argo-sub --no-create-home --shell "$_shell" argo-sub
  fi
}

# CONFIG_DIR/INSTALL_DIR 是符号链接时 fail-closed：mkdir -p、写文件、改权限、
# 回滚恢复都会跟随链接落到目标目录，manifest 只记链接本身、无法完整备份
# 目标目录元数据。拒绝继续，要求人工把链接换回真实目录后重跑。
check_install_dirs_not_symlink() {
  local _d
  for _d in "$CONFIG_DIR" "$INSTALL_DIR"; do
    if [[ -L "$_d" ]]; then
      warn "目录是符号链接，拒绝继续（不跟随修改目标目录）: $_d -> $(readlink "$_d" 2>/dev/null || echo '?')"
      return 1
    fi
  done
}

# 写凭据/汇总文件前先删符号链接本身：重定向/cp/chmod 都会跟随链接
# 写穿到目标文件（改内容+权限），删链接后写的是新建普通文件。
unlink_if_symlink() { [[ -L "$1" ]] && rm -f "$1"; return 0; }
# 原子写文件：同目录临时普通文件写好再 mv 替换，目标是符号链接时只替换
# 链接本身、绝不写穿目标（unit/BBR/env 统一走这里）。$1=目标 $2=权限(默认644)
atomic_cat() {
  local _dst="$1" _mode="${2:-644}" _tmp
  _tmp="$(mktemp "$(dirname "$_dst")/.argo-tmp.XXXXXX")" || return 1
  if cat >"$_tmp" && chmod "$_mode" "$_tmp" && mv -f "$_tmp" "$_dst"; then return 0; fi
  rm -f "$_tmp"; return 1
}

# 订阅文件/目录权限统一收放：on 时 argo-sub 组读（目录 750、文件 640）；
# off 时完整回收——订阅文件 root:root 600、配置目录 root:root 700，
# 不能只停服务删 unit 就留组读权限（argo-sub 仍能读节点凭据）。
# 符号链接绝不 chown/chmod 跟随到目标：off 时只删链接本身，on 时拒绝。
apply_sub_perms() { # $1=on|off
  local _mode="$1" _f
  local -a _files=("$CONFIG_DIR/sub.txt" "$CONFIG_DIR/clash.yaml" "$CONFIG_DIR/sub.env")
  if [[ "$_mode" == on ]]; then
    [[ -d "$CONFIG_DIR" && ! -L "$CONFIG_DIR" ]] || { warn "配置目录不存在或是符号链接，拒绝授予订阅权限: $CONFIG_DIR"; return 1; }
    for _f in "${_files[@]}"; do
      [[ -L "$_f" ]] && { warn "订阅文件是符号链接，拒绝授予组读权限: $_f"; return 1; }
    done
    chgrp argo-sub "$CONFIG_DIR" || return 1
    chmod 750 "$CONFIG_DIR" || return 1
    for _f in "${_files[@]}"; do
      [[ -f "$_f" ]] || continue
      chgrp argo-sub "$_f" || return 1
      chmod 640 "$_f" || return 1
    done
  elif [[ "$_mode" == off ]]; then
    # 目录链接检查必须在动任何文件之前：否则 $_files 经链接落到目标目录，
    # chown/chmod 会跟随改目标文件，查到目录是链接时已经晚了
    if [[ -L "$CONFIG_DIR" ]]; then
      warn "配置目录是符号链接，不跟随修改目标权限: $CONFIG_DIR"; return 1
    fi
    for _f in "${_files[@]}"; do
      if [[ -L "$_f" ]]; then
        rm -f "$_f" || return 1   # 只删链接本身，不动目标文件
      elif [[ -f "$_f" ]]; then
        chown root:root "$_f" || return 1
        chmod 600 "$_f" || return 1
      fi
    done
    if [[ -d "$CONFIG_DIR" ]]; then
      chown root:root "$CONFIG_DIR" || return 1
      chmod 700 "$CONFIG_DIR" || return 1
    fi
  else
    warn "apply_sub_perms 参数只能是 on/off: $_mode"; return 1
  fi
}

# ---------- 订阅短链服务（内嵌 Python） ----------
build_sub_server_py() {
  cat <<'PYEOF'
import os, threading, time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_BODY = 5 * 1024 * 1024
SEM = threading.BoundedSemaphore(32)
RATE = {}
RATE_LOCK = threading.Lock()

MAX_RATE_IPS = 4096
_cleanup_keys = None  # 增量清理游标：每请求至多扫一小批，不持锁遍历整字典
def _rate_cleanup(now, budget=32):
    global _cleanup_keys
    if len(RATE) <= 1024:
        _cleanup_keys = None
        return
    if _cleanup_keys is None:
        _cleanup_keys = iter(list(RATE.keys()))  # 快照键表，删除时不扰动迭代
    for _ in range(budget):
        try:
            k = next(_cleanup_keys)
        except StopIteration:
            _cleanup_keys = None
            break
        v = RATE.get(k)
        if v is not None and (not v or v[-1] < now - 60):
            del RATE[k]
def rate_ok(ip):
    now = time.monotonic()
    with RATE_LOCK:
        # 增量清理过期 IP 记录，防无限增长；上限 4096，清理后仍超限拒绝新 IP。
        # 满额时多扫一批（仍有界），避免过期记录未清就误拒新 IP。
        _rate_cleanup(now, budget=256 if len(RATE) >= MAX_RATE_IPS else 32)
        if ip not in RATE and len(RATE) >= MAX_RATE_IPS:
            return False
        q = RATE.setdefault(ip, deque())
        while q and q[0] < now - 60:
            q.popleft()
        if len(q) >= 60:
            return False
        q.append(now)
        return True

PORT = int(os.environ["SUB_PORT"])
ROUTES = {
    "/" + os.environ["SUB_PATH"]: (os.environ["SUB_FILE"], "text/plain; charset=utf-8"),
    "/" + os.environ["CLASH_SUB_PATH"]: (os.environ["CLASH_SERVE_FILE"], "text/yaml; charset=utf-8"),
}

class Handler(BaseHTTPRequestHandler):
    timeout = 10  # socket 读取超时，慢连接不长期占名额
    def version_string(self):
        return "nginx"
    def _serve(self, head_only=False):
        self._serve_inner(head_only)
    def _serve_inner(self, head_only=False):
        route = ROUTES.get(self.path.split("?", 1)[0])
        if route is None:  # 404 不计入限流（扫描不挤占正常订阅额度）
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        # 经 Tunnel 时真实客户端 IP 在 CF-Connecting-IP（本服务只监听
        # 127.0.0.1，能直连者已在本机）；格式不合法回退连接地址
        ip = self.headers.get("CF-Connecting-IP", "").strip()
        if not ip or len(ip) > 45 or any(c not in "0123456789abcdefABCDEF:." for c in ip):
            ip = self.client_address[0]
        if not rate_ok(ip):
            self.send_response(429)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        try:
            if os.path.getsize(route[0]) > MAX_BODY:
                self.send_response(500)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            with open(route[0], "rb") as f:
                body = f.read(MAX_BODY)
        except OSError:
            self.send_response(500)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", route[1])
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if not head_only:
            self.wfile.write(body)
    def do_GET(self):
        self._serve()
    def do_HEAD(self):
        self._serve(head_only=True)
    def log_message(self, *args):
        pass

class BoundedServer(ThreadingHTTPServer):
    daemon_threads = True
    def process_request(self, request, client_address):
        # 线程数受信号量约束：名额满直接关连接，不无限 spawn 线程
        if not SEM.acquire(blocking=False):
            try:
                request.close()
            except OSError:
                pass
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            # 线程创建失败时 process_request_thread 不会运行，必须在此释放名额并关 socket
            SEM.release()
            try:
                request.close()
            except OSError:
                pass
            raise
    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            SEM.release()

# 只监听 127.0.0.1 明文：经 Tunnel / 分流代理转发，TLS 在 CF 边缘终结，
# 本地无 本地 TLS 包装、无双栈绑定，不存在证书权限/IPv6 双栈启动失败面
BoundedServer(("127.0.0.1", PORT), Handler).serve_forever()
PYEOF
}


# ---------- 路径分流代理（临时隧道用，内嵌 Python） ----------
# quick tunnel 只能转发一个本地服务，分流代理按路径转发到 WS/XHTTP/订阅端口。
# 原始 TCP 转发，兼容 WS 升级与 XHTTP 流式。
build_dispatch_py() {
  cat <<'DISPATCH_EOF'
import os, socket, threading

PORT = int(os.environ["DISPATCH_PORT"])
ROUTES = []
for item in os.environ.get("DISPATCH_ROUTES", "").split(","):
    if "=" in item:
        path, port = item.split("=", 1)
        path = path.strip("/")
        # 前缀校验：只允许路径字符、非空、不重复；端口 1024-65535
        if not path or any(c not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789/_-" for c in path) or ".." in path or "//" in path:
            raise SystemExit("DISPATCH_ROUTES 路径不合法: " + path)
        port = int(port)
        if not 1024 <= port <= 65535:
            raise SystemExit("DISPATCH_ROUTES 端口不合法: " + str(port))
        if any(p == "/" + path for p, _ in ROUTES):
            raise SystemExit("DISPATCH_ROUTES 路径重复: " + path)
        ROUTES.append(("/" + path, port))
ROUTES.sort(key=lambda r: -len(r[0]))  # 最长前缀优先

def relay(src, dst):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        for sock in (src, dst):
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

def handle(client):
    try:
        client.settimeout(30)
        buf = b""
        while b"\r\n\r\n" not in buf and len(buf) < 65536:
            chunk = client.recv(4096)
            if not chunk:
                client.close()
                return
            buf += chunk
        first = buf.split(b"\r\n", 1)[0].decode("latin1")
        parts = first.split(" ")
        path = parts[1].split("?", 1)[0] if len(parts) > 1 else "/"
        target = None
        for prefix, port in ROUTES:
            if path == prefix or path.startswith(prefix + "/"):
                target = port
                break
        if target is None:
            client.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
            client.close()
            return
        upstream = socket.create_connection(("127.0.0.1", target), timeout=10)
        upstream.settimeout(3600)  # relay 空闲超时，防连接永久占名额
        client.settimeout(3600)
        upstream.sendall(buf)
        threading.Thread(target=relay, args=(client, upstream), daemon=True).start()
        relay(upstream, client)
    except OSError:
        try:
            client.close()
        except OSError:
            pass

SEM = threading.BoundedSemaphore(128)  # 连接上限：慢连接不无限 spawn 线程
def handle_bounded(client):
    try:
        handle(client)
    finally:
        SEM.release()
server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("127.0.0.1", PORT))
server.listen(128)
while True:
    conn, _ = server.accept()
    if not SEM.acquire(blocking=False):
        conn.close()
        continue
    try:
        threading.Thread(target=handle_bounded, args=(conn,), daemon=True).start()
    except RuntimeError:
        SEM.release()
        conn.close()
DISPATCH_EOF
}

valid_warp_reg() { # $1=文件：字段/密钥/IP/endpoint 完整校验
  local _f="$1"
  [[ -f "$_f" ]] || return 1
  jq -e '
    (.privateKey | type == "string" and contains("PRIVATE KEY"))
    and (.publicKey | type == "string" and length >= 40)
    and (.address | type == "array" and length > 0 and all(.[]; type == "string" and length > 0))
    and ((.endpoint // "162.159.198.2") | type == "string" and length > 0)
  ' "$_f" >/dev/null 2>&1 || return 1
  jq -r '.privateKey' "$_f" | openssl pkey -noout >/dev/null 2>&1 || return 1
  jq -r '.address[]' "$_f" | while read -r _a; do
    _a="${_a%%/*}"
    python3 -c 'import ipaddress,sys; ipaddress.ip_address(sys.argv[1])' "$_a" 2>/dev/null || exit 1
  done || return 1
  local _ep; _ep="$(jq -r '.endpoint // "162.159.198.2"' "$_f")"
  [[ "$_ep" =~ ^[A-Za-z0-9.:-]+$ ]] || return 1
}
register_warp_masque() { # 成功时写 $TMPDIR_WORK/warp-reg.json 并返回 0
  local base="https://api.cloudflareclient.com/v0a4471"
  local ver="a-6.35-4471" host_name wg_pub reg_id reg_token
  host_name="$(hostname)"
  # POST 成功但 enroll 失败时中间状态持久化（600），重跑续 enroll 不重复注册；
  # self-test-warp 不落盘。pending 不进回滚清单：远端设备已建，删了就无法复用。
  local pending=""
  [[ "${SELF_TEST_WARP:-0}" == 1 ]] || pending="$CONFIG_DIR/warp-reg-pending.json"
  if [[ -n "$pending" && -f "$pending" ]] && jq -e '.id and .token and .privateKey' "$pending" >/dev/null 2>&1; then
    reg_id="$(jq -r '.id' "$pending")"; reg_token="$(jq -r '.token' "$pending")"
    jq -r '.privateKey' "$pending" >"$TMPDIR_WORK/masque-key.pem"; chmod 600 "$TMPDIR_WORK/masque-key.pem"
    log "检测到未完成 WARP 注册（POST 已成功），续 enroll，不重复注册"
  else
  # 注册先要一个 WireGuard 公钥占位（enroll MASQUE 密钥时会替换它）
  openssl genpkey -algorithm X25519 -out "$TMPDIR_WORK/wg.pem" >/dev/null 2>&1 || return 1
  wg_pub="$(openssl pkey -in "$TMPDIR_WORK/wg.pem" -pubout -outform DER 2>/dev/null \
    | tail -c 32 | base64 -w0)"
  [[ "${#wg_pub}" == 44 ]] || return 1  # X25519 公钥 32 字节 base64 固定 44 字符
  jq -n --arg key "$wg_pub" --arg name "$host_name" \
    --arg tos "$(date -u +%Y-%m-%dT%H:%M:%S.000Z)" \
    '{key:$key, tos:$tos, type:"PC", model:"argo-node", name:$name}' \
    >"$TMPDIR_WORK/warp-reg-body.json"
  # 注册 POST 不自动重试：超时时服务端可能已建设备记录，重试会重复注册
  curl -fsS --connect-timeout 10 --max-time 20 -X POST "$base/reg" \
    -H "CF-Client-Version: $ver" -H "User-Agent: WARP for Android" \
    -H "Content-Type: application/json" \
    --data @"$TMPDIR_WORK/warp-reg-body.json" \
    -o "$TMPDIR_WORK/warp-reg-resp.json" 2>/dev/null \
    || { warn "WARP 注册 POST 失败/超时：无法确认远端是否已建设备记录，未盲重试"; return 1; }
  reg_id="$(jq -r '.id // empty' "$TMPDIR_WORK/warp-reg-resp.json")"
  reg_token="$(jq -r '.token // empty' "$TMPDIR_WORK/warp-reg-resp.json")"
  [[ -n "$reg_id" && -n "$reg_token" ]] || { warn "WARP 注册响应无 id/token（POST 超时丢响应时无法确认远端是否已建设备，下次可能重新注册）"; return 1; }
  # enroll ECDSA P-256 密钥（先生成，pending 里一并保存以便续 enroll）
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 \
    -out "$TMPDIR_WORK/masque-key.pem" >/dev/null 2>&1 || return 1
  if [[ -n "$pending" ]]; then
    mkdir -p "$CONFIG_DIR"
    ( umask 077; jq -n --arg id "$reg_id" --arg token "$reg_token" \
        --rawfile priv "$TMPDIR_WORK/masque-key.pem" \
        '{id:$id, token:$token, privateKey:$priv}' >"$pending.tmp" ) \
      && chmod 600 "$pending.tmp" && mv "$pending.tmp" "$pending" \
      || { warn "WARP 中间状态保存失败，停止 enroll，避免产生无法复用的远端注册"; rm -f "$pending.tmp"; return 1; }
  fi
  fi
  local pub_der_b64
  pub_der_b64="$(openssl pkey -in "$TMPDIR_WORK/masque-key.pem" -pubout -outform DER 2>/dev/null | base64 -w0)"
  [[ -n "$pub_der_b64" ]] || return 1
  jq -n --arg key "$pub_der_b64" --arg name "$host_name" \
    '{key:$key, key_type:"secp256r1", tunnel_type:"masque", name:$name}' \
    >"$TMPDIR_WORK/warp-enroll-body.json"
  # enroll PATCH 同样不自动重试；失败保留 pending，重跑续 enroll
  printf 'header = "Authorization: Bearer %s"\n' "$reg_token" \
    | curl -fsS --connect-timeout 10 --max-time 20 -K - -X PATCH "$base/reg/$reg_id" \
    -H "CF-Client-Version: $ver" -H "User-Agent: WARP for Android" \
    -H "Content-Type: application/json" \
    --data @"$TMPDIR_WORK/warp-enroll-body.json" \
    -o "$TMPDIR_WORK/warp-enroll-resp.json" 2>/dev/null \
    || { warn "WARP enroll 失败，中间状态已保留，重跑续 enroll 不重复注册"; return 1; }
  jq -n \
    --rawfile priv "$TMPDIR_WORK/masque-key.pem" \
    --slurpfile r "$TMPDIR_WORK/warp-enroll-resp.json" '
    ($r[0].config) as $c
    | {privateKey: $priv,
       publicKey: $c.peers[0].public_key,
       address: ([$c.interface.addresses.v4, $c.interface.addresses.v6]
                 | map(select(. != null and . != ""))),
       endpoint: (($c.peers[0].endpoint.v4 // "162.159.198.2")
                  | sub(":[0-9]+$"; ""))}' \
    >"$TMPDIR_WORK/warp-reg.json" || return 1
  valid_warp_reg "$TMPDIR_WORK/warp-reg.json" || { warn "WARP 注册结果校验不完整（密钥/地址/endpoint）"; return 1; }
  [[ -n "$pending" ]] && rm -f "$pending"  # enroll 完成，中间状态作废
  return 0
}
if [[ "$SELF_TEST_LIFECYCLE" == 1 ]]; then
  echo "== 生命周期只读检查（不改系统）=="
  for svc in argo-node argo-node-sub argo-dispatch argo-quick-tunnel cloudflared; do
    printf '%-22s enabled=%s active=%s\n' "$svc" \
      "$(systemctl is-enabled "$svc" 2>/dev/null | head -1)" \
      "$(systemctl is-active "$svc" 2>/dev/null | head -1)"
  done
  echo "BBR 运行参数: congestion=$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo ?) qdisc=$(sysctl -n net.core.default_qdisc 2>/dev/null || echo ?)"
  [[ -f /etc/sysctl.d/99-argo-node-bbr.conf ]] && echo "BBR conf 首行: $(head -1 /etc/sysctl.d/99-argo-node-bbr.conf)" || echo "BBR conf: 不存在"
  for f in /usr/local/argo-node/xray /usr/local/argo-node/geoip.dat /usr/local/argo-node/geosite.dat /etc/argo-node/config.json /etc/argo-node/warp-reg.json; do
    [[ -e "$f" ]] && echo "存在: $f" || echo "不存在: $f"
  done
  id argo-sub >/dev/null 2>&1 && echo "订阅用户 argo-sub: 存在" || echo "订阅用户 argo-sub: 不存在"
  cat <<'LCEOF'
== 真机生命周期清单（手动逐项验）==
1. 首次安装后重启 VPS，确认 argo-node/sub/cloudflared(或quick/dispatch) 状态正确
2. 保留旧配置重复安装，确认节点可用、出口不变
3. 安装中人为制造失败（如断网/错 token），检查文件/BBR运行参数/服务active是否恢复
4. 切换 warp/direct、关订阅、改端口重装，确认计划与实际一致
5. 卸载后检查 sysctl/服务/unit 只清脚本拥有的，用户同名 BBR conf 还原
6. 卸载后重装，检查端口、argo-sub 用户、订阅文件权限 640
LCEOF
  exit 0
fi
if [[ "$SELF_TEST_SCENARIOS" == 1 ]]; then
  command -v python3 >/dev/null || die "--self-test-scenarios 需要 python3"
  _scen_fail=0; _scen_not_run=0; _scen_timed_out=0
  # 总预算按最坏耗时重算：6 场景×(每场景 12s + timeout -k 2 宽限) +
  # 订阅实测 (30s + 宽限 2s) + 10s 缓冲；宽限不计入会在慢机器上假失败。
  _scen_case_timeout=12; _scen_sub_timeout=30; _scen_kill_after=2
  _scen_budget=$((6 * (_scen_case_timeout + _scen_kill_after) + _scen_sub_timeout + _scen_kill_after + 10))
  _scen_deadline=$((SECONDS + _scen_budget))
  _scen_tmp=""
  _scen_cleanup() { [[ -n "${_scen_tmp:-}" && -d "$_scen_tmp" ]] && rm -rf "$_scen_tmp"; }
  trap _scen_cleanup EXIT INT TERM
  _scen_case() { # $1=名称 $2..=期望子串；环境由调用方 export
    # 每场景独立进程组运行，单独记录耗时/退出码/失败输出；超时后整组清理，
    # 一个场景阻塞或失败不拖住其余场景，也不留子进程。
    local _name="$1"; shift
    local _out _rc=0 _case_fail=0 _pid _start_ms _end_ms _elapsed_ms
    local _remain=$((_scen_deadline - SECONDS))
    if [[ "$_remain" -le 0 ]]; then
      warn "场景 $_name 未运行：超过总预算 ${_scen_budget}s（耗时 0ms，退出码 124）"
      _scen_fail=1; _scen_not_run=$((_scen_not_run + 1)); return
    fi
    [[ "$_remain" -gt "$_scen_case_timeout" ]] && _remain="$_scen_case_timeout"
    _scen_case_tmp="$(mktemp)"
    _start_ms="$(date +%s%3N 2>/dev/null || echo $((SECONDS * 1000)))"
    if command -v setsid >/dev/null && command -v timeout >/dev/null; then
      ASSUME_YES=1 setsid timeout --signal=TERM --kill-after="$_scen_kill_after" "$_remain"         bash "$0" --dry-run </dev/null >"$_scen_case_tmp" 2>&1 &
      _pid=$!
      wait "$_pid" || _rc=$?
      # timeout 只杀主进程时，独立进程组内残留子进程一并清理
      if kill -0 -- "-$_pid" 2>/dev/null; then
        kill -TERM -- "-$_pid" 2>/dev/null || true
        sleep 1
        kill -KILL -- "-$_pid" 2>/dev/null || true
      fi
    elif command -v timeout >/dev/null; then
      ASSUME_YES=1 timeout --signal=TERM --kill-after="$_scen_kill_after" "$_remain"         bash "$0" --dry-run </dev/null >"$_scen_case_tmp" 2>&1 || _rc=$?
    else
      ASSUME_YES=1 bash "$0" --dry-run </dev/null >"$_scen_case_tmp" 2>&1 || _rc=$?
    fi
    _end_ms="$(date +%s%3N 2>/dev/null || echo $((SECONDS * 1000)))"
    _elapsed_ms=$((_end_ms - _start_ms)); [[ "$_elapsed_ms" -lt 0 ]] && _elapsed_ms=0
    _out="$(cat "$_scen_case_tmp")"; rm -f "$_scen_case_tmp"
    if [[ "$_rc" != 0 ]] || grep -q '\[x\]' <<<"$_out"; then
      [[ "$_rc" == 124 ]] && _scen_timed_out=$((_scen_timed_out + 1))
      warn "场景 $_name dry-run 失败（耗时 ${_elapsed_ms}ms，退出码 $_rc，124=超时）"
      printf '%s\n' "$_out" | tail -5 >&2
      _scen_fail=1; return
    fi
    local _want
    for _want in "$@"; do
      grep -qF "$_want" <<<"$_out" || { warn "场景 $_name 计划缺: $_want"; _case_fail=1; }
    done
    if [[ "$_case_fail" == 1 ]]; then
      warn "场景 $_name 断言失败（耗时 ${_elapsed_ms}ms，退出码 $_rc）"
      printf '%s\n' "$_out" | tail -5 >&2
      _scen_fail=1; return
    fi
    log "场景 $_name 通过（耗时 ${_elapsed_ms}ms，退出码 $_rc）"
  }
  export DOMAIN=node.example.com CF_PROTOCOL=http2 WS_PORT=21001 XHTTP_PORT=21002 \
    SUB_PORT=21003 DISPATCH_PORT=21000 WS_PATH=wsscen XHTTP_PATH=xhttpscen \
    SUB_PATH=subscen CLASH_SUB_PATH=subscen-clash ROUTING_MODE=full
  unset CF_API_TOKEN TUNNEL_TOKEN || true
  TUNNEL_MODE=fixed NODE_MODE=ws WARP_MODE=warp-masque SUB_MODE=on \
    _scen_case "ws/fixed/warp/sub-on" "VLESS+WS 本地 21001" "warp-masque" "短链本地 21003"
  TUNNEL_MODE=fixed NODE_MODE=xhttp WARP_MODE=direct SUB_MODE=off \
    _scen_case "xhttp/fixed/direct/sub-off" "VLESS+XHTTP 本地 21002" "VPS 直连" "不开启短链"
  TUNNEL_MODE=quick NODE_MODE=both WARP_MODE=warp-masque SUB_MODE=on \
    _scen_case "both/quick/warp/sub-on" "VLESS+WS" "VLESS+XHTTP" "临时隧道" "短链本地 21003"
  TUNNEL_MODE=fixed NODE_MODE=both WARP_MODE=direct SUB_MODE=on \
    _scen_case "both/fixed/direct/sub-on" "VLESS+WS" "VLESS+XHTTP" "VPS 直连" "短链本地 21003"
  TUNNEL_MODE=quick NODE_MODE=ws WARP_MODE=direct SUB_MODE=off \
    _scen_case "ws/quick/direct/sub-off" "VLESS+WS 本地 21001" "临时隧道" "不开启短链"
  TUNNEL_MODE=quick NODE_MODE=xhttp WARP_MODE=warp-masque SUB_MODE=off \
    _scen_case "xhttp/quick/warp/sub-off" "VLESS+XHTTP 本地 21002" "warp-masque" "不开启短链"
  # 订阅服务本地实测 200/404/429
  _scen_tmp="$(mktemp -d)"
  build_sub_server_py >"$_scen_tmp/sub-server.py"
  printf 'scen-sub-body' >"$_scen_tmp/sub.txt"
  printf 'scen-clash-body' >"$_scen_tmp/clash.yaml"
  _scen_sub_remain=$((_scen_deadline - SECONDS))
  [[ "$_scen_sub_remain" -gt "$_scen_sub_timeout" ]] && _scen_sub_remain="$_scen_sub_timeout"
  _scen_timeout=(); command -v timeout >/dev/null && _scen_timeout=(timeout --signal=TERM --kill-after="$_scen_kill_after" "$_scen_sub_remain")
  _scen_sub_start_ms="$(date +%s%3N 2>/dev/null || echo $((SECONDS * 1000)))"
  _scen_sub_rc=0
  if [[ "$_scen_sub_remain" -le 0 ]]; then
    warn "场景订阅本地实测未运行：超过总预算 ${_scen_budget}s（耗时 0ms，退出码 124）"
    _scen_fail=1; _scen_not_run=$((_scen_not_run + 1))
  elif "${_scen_timeout[@]}" python3 - "$_scen_tmp" <<'PYEOF'
import os, signal, socket, subprocess, sys, time, urllib.request, urllib.error
# 外层 timeout 发 TERM 时转成异常走 finally，确保订阅子进程被 terminate/wait
def _term(signum, frame):
    raise SystemExit(124)
signal.signal(signal.SIGTERM, _term)
signal.signal(signal.SIGINT, _term)
tmp = sys.argv[1]
s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
env = dict(os.environ, SUB_PORT=str(port), SUB_PATH="subscen",
           CLASH_SUB_PATH="subscen-clash",
           SUB_FILE=tmp + "/sub.txt", CLASH_SERVE_FILE=tmp + "/clash.yaml")
proc = subprocess.Popen([sys.executable, tmp + "/sub-server.py"], env=env)
def alive():
    rc = proc.poll()
    if rc is not None:
        raise RuntimeError(f"sub server exited early rc={rc}")
deadline = time.monotonic() + 25  # 整个订阅实测总超时，429 循环不无限拖
def code(path):
    remain = deadline - time.monotonic()
    if remain <= 0:
        raise TimeoutError("scenario sub test total timeout")
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=min(5, remain)) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
try:
    for _ in range(50):
        alive()  # 进程已死就立即失败，不空等重试
        try:
            c, body = code("/subscen"); break
        except Exception:
            time.sleep(0.1)
    alive()
    assert c == 200 and body == b"scen-sub-body", (c, body)
    c, _ = code("/nope"); assert c == 404, c
    seen429 = False
    for _ in range(70):
        alive()
        c, _ = code("/subscen")
        if c == 429:
            seen429 = True; break
    assert seen429, "no 429 within 70 requests"
    print("sub local 200/404/429 ok")
finally:
    proc.terminate()
    try: proc.wait(timeout=5)
    except Exception:
        proc.kill(); proc.wait()
PYEOF
  then
    _scen_sub_end_ms="$(date +%s%3N 2>/dev/null || echo $((SECONDS * 1000)))"
    log "场景订阅本地实测通过（200/404/429，耗时 $((_scen_sub_end_ms - _scen_sub_start_ms))ms，退出码 0）"
  else
    _scen_sub_rc=$?
    _scen_sub_end_ms="$(date +%s%3N 2>/dev/null || echo $((SECONDS * 1000)))"
    [[ "$_scen_sub_rc" == 124 ]] && _scen_timed_out=$((_scen_timed_out + 1))
    warn "场景订阅本地实测失败（耗时 $((_scen_sub_end_ms - _scen_sub_start_ms))ms，退出码 $_scen_sub_rc，124=超时）"
    _scen_fail=1
  fi
  _scen_cleanup; trap - EXIT INT TERM
  # 清理后核查：临时目录须已删（订阅子进程由 python finally terminate/wait，
  # dry-run 子进程由独立进程组整组清理，残留会在上方计失败）
  if [[ -n "${_scen_tmp:-}" && -e "$_scen_tmp" ]]; then
    warn "场景测试临时目录未清理: $_scen_tmp"; _scen_fail=1
  fi
  [[ "$_scen_fail" == 0 ]] || die "场景测试未全部通过：超时 $_scen_timed_out 项、未运行 $_scen_not_run 项（总预算 ${_scen_budget}s，见上方）"
  log "场景测试通过：dry-run 矩阵 6 组 + 订阅 200/404/429。真机项未覆盖：首次/重复安装、端口变更、关订阅、warp/direct 切换、卸载后重装、Tunnel 真实连通"
  exit 0
fi
if [[ "$SELF_TEST_WARP" == 1 ]]; then
  command -v jq >/dev/null || die "--self-test-warp 需要 jq"
  TMPDIR_WORK="$(mktemp -d)"
  trap 'rm -rf "$TMPDIR_WORK"' EXIT
  if register_warp_masque; then
    build_warp_outbound "$TMPDIR_WORK/warp-reg.json" | jq -e '.tag == "warp-masque" and .settings.address' >/dev/null \
      || die "WARP 注册成功但出站生成失败"
    log "WARP MASQUE 真实注册测试通过（测试设备未保存）"
    exit 0
  fi
  die "WARP MASQUE 真实注册测试失败"
fi
if [[ "$SELF_TEST" == 1 ]]; then
  command -v jq >/dev/null || die "self-test 需要 jq"
  CLIENT_UUID="00000000-0000-4000-8000-000000000000"
  DOMAIN="node.example.com" PREFERRED_HOST="cloudflare.182682.xyz" PREFERRED_HOST2="www.shopify.com" WS_PORT=10001 XHTTP_PORT=10002 NEED_WS=1 NEED_XHTTP=1
  WS_PATH="wstestpath" XHTTP_PATH="xhttptestpath"
  ROUTING_MODE="full" EXIT_TAG="direct"
  build_xray_config "" | jq -e '
    (.inbounds | length) == 2
    and .inbounds[0].listen == "127.0.0.1"
    and .inbounds[0].streamSettings.network == "ws"
    and .inbounds[0].streamSettings.wsSettings.path == "/wstestpath"
    and .inbounds[0].streamSettings.wsSettings.maxEarlyData == 2048
    and .inbounds[1].listen == "127.0.0.1"
    and .inbounds[1].streamSettings.network == "xhttp"
    and .inbounds[1].streamSettings.xhttpSettings.mode == "packet-up"
    and .inbounds[1].streamSettings.xhttpSettings.noSSEHeader == true
    and .inbounds[1].streamSettings.xhttpSettings.xPaddingBytes == "100-1000"
    and (.routing.rules | length) == 9
    and .routing.rules[-1].outboundTag == "direct"
    and .geodata.cron == "0 4 * * *"
    and ([.outbounds[].tag] == ["direct", "blocked"])' >/dev/null
  _warp_tmp="$(mktemp)"
  echo '{"privateKey":"priv","publicKey":"pub","address":["172.16.0.2","2606:4700:110::2"],"endpoint":"162.159.198.2"}' >"$_warp_tmp"
  EXIT_TAG="warp-masque"
  build_warp_outbound "$_warp_tmp" >"$_warp_tmp.out"
  build_xray_config "$_warp_tmp.out" | jq -e '
    ([.outbounds[].tag] | index("warp-masque") != null)
    and .routing.rules[-2].outboundTag == "warp-masque"
    and .routing.rules[-1].outboundTag == "warp-masque"' >/dev/null
  rm -f "$_warp_tmp" "$_warp_tmp.out"
  ROUTING_MODE="none" EXIT_TAG="direct"
  build_xray_config "" | jq -e '(.routing.rules | length) == 1
    and (has("geodata") | not)' >/dev/null
  ROUTING_MODE="full"
  build_ws_link | grep 'type=ws&host=node.example.com&path=%2Fwstestpath%3Fed%3D2048' >/dev/null
  build_ws_link | grep 'alpn=http%2F1.1' >/dev/null
  build_xhttp_link | grep 'type=xhttp&host=node.example.com&path=%2Fxhttptestpath&mode=packet-up&extra=%7B%22xPaddingBytes%22%3A%22100-1000%22%7D' >/dev/null
  build_clash_yaml | grep 'name: "argo-ws"' >/dev/null
  build_clash_yaml | grep 'name: "argo-xhttp"' >/dev/null
  build_clash_yaml | grep 'mode: packet-up' >/dev/null
  build_clash_yaml | grep 'x-padding-bytes: "100-1000"' >/dev/null
  build_clash_yaml | grep 'path: /wstestpath?ed=2048' >/dev/null
  build_clash_yaml | grep 'max-early-data: 2048' >/dev/null
  build_clash_yaml | grep 'argo-ws-优选2' >/dev/null
  build_ws_link "$PREFERRED_HOST2" "-优选2" | grep 'www.shopify.com:443.*sni=node.example.com' >/dev/null
  build_clash_yaml | grep 'MATCH,🐟 漏网之鱼' >/dev/null
  NEED_XHTTP=0
  build_xray_config "" | jq -e '(.inbounds | length) == 1
    and .inbounds[0].tag == "ws-in"' >/dev/null
  if build_clash_yaml | grep 'argo-xhttp' >/dev/null; then
    die "self-test 失败：单 WS 时 Clash 不应有 xhttp"
  fi
  NEED_WS=0 NEED_XHTTP=1
  build_xray_config "" | jq -e '(.inbounds | length) == 1
    and .inbounds[0].tag == "xhttp-in"' >/dev/null
  NEED_WS=1
  SUB_MODE=on SUB_PORT=10003 SUB_PATH="subtestpath" CLASH_SUB_PATH="subtestpath-clash"
  build_ingress_json | jq -e '
    (.config.ingress | length) == 5
    and .config.ingress[0].hostname == "node.example.com"
    and .config.ingress[0].path == "^/wstestpath$"
    and .config.ingress[0].service == "http://localhost:10001"
    and .config.ingress[1].path == "^/xhttptestpath(/.*)?$"
    and .config.ingress[1].service == "http://localhost:10002"
    and .config.ingress[2].path == "^/subtestpath-clash$"
    and .config.ingress[3].path == "^/subtestpath$"
    and .config.ingress[3].service == "http://localhost:10003"
    and .config.ingress[4].service == "http_status:404"' >/dev/null
  SUB_MODE=off
  build_ingress_json | jq -e '(.config.ingress | length) == 3' >/dev/null
  SUB_MODE=on
  printf '%s' '[{"hostname":"other.example.com","service":"http://localhost:8080"},{"hostname":"node.example.com","path":"^/oldpath$","service":"http://localhost:10001"},{"service":"http_status:404"}]' \
    | merge_ingress_json | jq -e '
      (.config.ingress | length) == 6
      and .config.ingress[0].hostname == "other.example.com"
      and ([.config.ingress[] | select(.path == "^/oldpath$")] | length) == 0
      and .config.ingress[1].path == "^/wstestpath$"
      and .config.ingress[5].service == "http_status:404"' >/dev/null
  if command -v python3 >/dev/null; then
    _sub_tmp="$(mktemp)"
    build_sub_server_py >"$_sub_tmp"
    python3 -m py_compile "$_sub_tmp" || die "self-test 失败：订阅服务 python 语法"
    build_dispatch_py >"$_sub_tmp"
    python3 -m py_compile "$_sub_tmp" || die "self-test 失败：分流代理 python 语法"
    rm -f "$_sub_tmp"
  fi
  NEED_WS=1 NEED_XHTTP=1
  _yaml_tmp="$(mktemp)"
  build_clash_yaml >"$_yaml_tmp"
  if python3 -c 'import yaml' 2>/dev/null; then
    python3 -c 'import yaml,sys; d=yaml.safe_load(open(sys.argv[1])); assert d["proxies"] and d["rules"]' "$_yaml_tmp" \
      || { rm -f "$_yaml_tmp"; die "self-test 失败：Clash YAML 解析"; }
    log "self-test Clash YAML 解析通过"
  else
    warn "self-test 无 PyYAML，跳过 YAML 解析"
  fi
  _mihomo_bin="$(command -v mihomo || command -v clash-meta || command -v clash || true)"
  if [[ -n "$_mihomo_bin" ]]; then
    "$_mihomo_bin" -t -f "$_yaml_tmp" >/dev/null 2>&1 \
      || { rm -f "$_yaml_tmp"; die "self-test 失败：Mihomo 配置校验"; }
    log "self-test Mihomo 配置校验通过"
  fi
  rm -f "$_yaml_tmp"
  _xray_bin=""
  [[ -x /usr/local/argo-node/xray ]] && _xray_bin=/usr/local/argo-node/xray
  [[ -z "$_xray_bin" ]] && _xray_bin="$(command -v xray || true)"
  if [[ -n "$_xray_bin" ]]; then
    _cfg_tmp="$(mktemp)"
    build_xray_config "" >"$_cfg_tmp"
    "$_xray_bin" run -test -config "$_cfg_tmp" >/dev/null 2>&1 || { rm -f "$_cfg_tmp"; die "self-test 失败：Xray 内核拒绝配置"; }
    rm -f "$_cfg_tmp"
    log "self-test 内核校验通过（$_xray_bin）"
  else
    warn "self-test 未找到 Xray 二进制，跳过内核校验（正式安装时会校验）"
  fi
  # 静态断言防自匹配：排除自检断言行本身，只查业务代码
  _grep_code() { ( set +o pipefail; grep -v 'self-test 失败' "$0" | grep -q -- "$@" ); }
  _grep_code_e() { ( set +o pipefail; grep -v 'self-test 失败' "$0" | grep -qE -- "$1" ); }
  if _grep_code "find /roo[t] /tmp"; then die "self-test 失败：cleanup 不应通配扫描删除"; fi
  if _grep_code "backup-[*]"; then die "self-test 失败：不应删除 backup 通配目录"; fi
  _grep_code '_expected.*==.*_actual' || die "self-test 失败：校验 die 路径缺失"
  _grep_code "backup_bbr_prev" || die "self-test 失败：BBR 备份逻辑缺失"
  _grep_code "bbr-prev.txt" || die "self-test 失败：BBR 记录文件缺失"
  _grep_code "on_install_error" || die "self-test 失败：失败恢复逻辑缺失"
  if _grep_code "ufw allo[w]"; then die "self-test 失败：Tunnel 模式不应放行防火墙"; fi
  _grep_code 'BBR_MODE="${BBR_MODE:-on}"' || die "self-test 失败：BBR_MODE 应尊重用户 off"
  _grep_code "old_own_ports" || die "self-test 失败：端口预检应排除旧安装端口"
  _grep_code "BoundedSemaphore(32)" || die "self-test 失败：订阅并发限制缺失"
  _grep_code "rate_ok" || die "self-test 失败：订阅限速缺失"
  _grep_code "MAX_BODY = 5" || die "self-test 失败：订阅响应上限缺失"
  _grep_code "ProtectSystem=strict" || die "self-test 失败：订阅 unit 沙箱缺失"
  _grep_code "os-release" || die "self-test 失败：发行版检测缺失"
  _grep_code '_sub_code.*== 200' || die "self-test 失败：装完订阅验证缺失"
  _grep_code "backup_rollback" || die "self-test 失败：真回滚备份缺失"
  _grep_code "restore_rollback" || die "self-test 失败：真回滚恢复缺失"
  _grep_code "cloudflared.list.bak-argo" || die "self-test 失败：apt 源应备份不删除"
  if _grep_code "rm -f /etc/apt/sources.list.d/cloudflare[d]"; then die "self-test 失败：不应直接删除 cloudflared 源"; fi
  _grep_code "restore_bbr_prev" || die "self-test 失败：BBR 恢复逻辑缺失"
  _grep_code 'A-Za-z0-9/_-' || die "self-test 失败：路径字符集校验缺失"
  _grep_code "ensure_sub_user" || die "self-test 失败：订阅低权限用户缺失"
  _grep_code "User=[a]rgo-sub" || die "self-test 失败：订阅 unit 应降权运行"
  _grep_code "Group=[a]rgo-sub" || die "self-test 失败：订阅 unit 组缺失"
  _grep_code "chmod 640" || die "self-test 失败：订阅文件组读权限缺失"
  _grep_code "SELF_TEST_SCENARIOS" || die "self-test 失败：场景测试缺失"
  _grep_code "# ArgoX-nd manage[d]" || die "self-test 失败：BBR 所有权标记缺失"
  _grep_code "bbr_conf_is_ours" || die "self-test 失败：BBR 应只认标记"
  _grep_code "bbr-conf-orig.txt" || die "self-test 失败：用户 BBR 原文件备份缺失"
  _grep_code "ROLLBACK_SERVICES" || die "self-test 失败：回滚应记录服务启用状态"
  _grep_code "sub-server.py" || die "self-test 失败：回滚应含订阅脚本"
  _grep_code "dispatch.py" || die "self-test 失败：回滚应含分流脚本"
  grep -v 'self-test 失败' "$0" | grep -c "cloudflared.list.bak-argo" | grep -qv "^[0-2]$" || die "self-test 失败：apt 源应尝试恢复验证"
  _grep_code "sysctl-runtime" || die "self-test 失败：回滚应恢复 BBR 运行参数"
  _grep_code "is-active" || die "self-test 失败：回滚应记录服务 active 状态"
  _grep_code "geoip.dat" || die "self-test 失败：回滚应含 geoip"
  _grep_code "timeout = 10" || die "self-test 失败：订阅 socket 超时缺失"
  _grep_code "BoundedServer" || die "self-test 失败：订阅线程应受信号量约束"
  _grep_code "MAX_RATE_IPS = 4096" || die "self-test 失败：订阅限流应有 IP 上限"
  _grep_code "len(RATE) <= 1024" || die "self-test 失败：订阅限速记录应清理"
  _grep_code "--connect-timeout" || die "self-test 失败：下载连接超时缺失"
  _grep_code "--retry-max-time" || die "self-test 失败：下载重试总超时缺失"
  _grep_code "SELF_TEST_LIFECYCLE" || die "self-test 失败：生命周期测试缺失"
  if _grep_code "acme[.]sh"; then die "self-test 失败：本项目不应装 acme"; fi
  [[ "$(head -1 "$0")" == '#!/usr/bin/env bash' ]] || die "self-test 失败：shebang 应为第一行"
  [[ "$(grep -c '^on_install_error()' "$0")" == 1 ]] || die "self-test 失败：on_install_error 应只定义一次"
  _grep_code "rollback_path_ok" || die "self-test 失败：回滚白名单缺失"
  if _grep_code "ssl[.]wrap_socket"; then die "self-test 失败：订阅不应本地 TLS 包装"; fi
  _grep_code 'BoundedServer(("127.0.0.1"' || die "self-test 失败：订阅应只监听回环"
  _grep_code "CLIENT_UUID.*=~" || die "self-test 失败：UUID 格式校验缺失"
  if ( set +o pipefail; grep -v 'self-test 失败' "$0" | grep -E 'curl.*-X (POST|PATCH)' | grep -q -- '--retr[y]' ); then die "self-test 失败：WARP 注册不应自动重试"; fi
  _grep_code "_scen_cleanup" || die "self-test 失败：场景测试应有 trap 清理"
  if _grep_code 'echo cub[i]c'; then die "self-test 失败：BBR 读取失败不应猜值"; fi
  _grep_code "on_install_exit" || die "self-test 失败：EXIT 统一回滚入口缺失"
  _grep_code "INSTALL_ROLLBACK_DONE" || die "self-test 失败：回滚防重复缺失"
  _grep_code "RB_FAILURES" || die "self-test 失败：回滚失败清单缺失"
  _grep_code "external-cf-state" || die "self-test 失败：CF 外部修改记录缺失"
  _grep_code "external-dns-original" || die "self-test 失败：DNS 原记录备份缺失"
  _grep_code "argo_sub_policy=retain-if-created" || die "self-test 失败：argo-sub 保留策略未记录"
  if _grep_code 'install-argo-node.sh.\[0-9\]'; then die "self-test 失败：清理不应通配删临时文件"; fi
  if _grep_code_e 'curl.*Authorization: Bearer \$'; then die "self-test 失败：token 不应进 curl 命令行"; fi
  # 行为测试：回滚函数不在 SELF_TEST_WARP 分支内，普通模式可达；模拟 die 经 EXIT 调回滚
  _warp_if="$(grep -n '^if \[\[ "$SELF_TEST_WARP" == 1 \]\]; then' "$0" | cut -d: -f1)"
  _warp_fi="$(awk -v s="$_warp_if" 'NR>s && /^fi$/{print NR; exit}' "$0")"
  _err_def="$(grep -n '^on_install_error()' "$0" | cut -d: -f1)"
  _exit_def="$(grep -n '^on_install_exit()' "$0" | cut -d: -f1)"
  [[ -n "$_warp_if" && -n "$_warp_fi" && "$_err_def" -gt "$_warp_fi" && "$_exit_def" -gt "$_warp_fi" ]] \
    || die "self-test 失败：回滚函数应在 SELF_TEST_WARP 分支外定义（warp $_warp_if-$_warp_fi, err $_err_def）"
  _rb_test_dir="$(mktemp -d)"
  sed -n '/^on_install_error()/,/^check_install_dirs_not_symlink/p' "$0" | sed '$d' >"$_rb_test_dir/fns.sh"
  if RB_MARKER="$_rb_test_dir/marker" RB_FNS="$_rb_test_dir/fns.sh" bash -c '
    set -u
    die() { printf "[x] %s\n" "$*" >&2; exit 1; }
    warn() { printf "[!] %s\n" "$*" >&2; }
    restore_rollback() { touch "$RB_MARKER"; return 0; }
    INSTALL_ROLLBACK_ARMED=1 INSTALL_SUCCEEDED=0 INSTALL_ROLLBACK_DONE=0 INSTALL_ERROR_LINE=""
    TMPDIR_WORK=/tmp/tmp.rbtest-nonexistent
    source "$RB_FNS"
    declare -F on_install_error >/dev/null || exit 3
    declare -F on_install_exit >/dev/null || exit 4
    trap on_install_exit EXIT
    die "模拟安装失败"
  ' 2>/dev/null; then
    rm -rf "$_rb_test_dir"; die "self-test 失败：模拟 die 应非零退出"
  fi
  [[ -f "$_rb_test_dir/marker" ]] || { rm -rf "$_rb_test_dir"; die "self-test 失败：模拟 die 未经 EXIT 调用回滚"; }
  rm -rf "$_rb_test_dir"
  log "self-test 回滚行为测试通过（普通模式 declare -F + die 经 EXIT 调回滚）"
  # 行为测试：masked unit 完整回滚——原 unit 为符号链接（哨兵目标代替 /dev/null
  # 以便检测 chmod 跟随），快照后被普通文件覆盖，die 经 EXIT 回滚须恢复链接
  # 且绝不 chmod 链接目标；manifest 类型须为 l，即使 mode 被篡改为 777 也不执行。
  _masked_dir="$(mktemp -d)"
  sed -n '/^backup_rollback()/,/^check_install_dirs_not_symlink/p' "$0" | sed '$d' >"$_masked_dir/fns.sh"
  if ! MASKED_DIR="$_masked_dir" bash -c '
    set -u
    log() { :; }; warn() { printf "[!] %s\n" "$*" >&2; }
    die() { printf "[x] %s\n" "$*" >&2; exit 1; }
    backup_unit_takeover() { :; }
    systemctl() {
      case "$1" in
        is-enabled) echo masked ;;
        is-active) echo inactive ;;
        show) echo "" ;;
        *) return 0 ;;
      esac
    }
    sysctl() { echo testvalue; }
    crontab() { return 1; }
    CONFIG_DIR="$MASKED_DIR/etc/argo-node"
    INSTALL_DIR="$MASKED_DIR/usr/local/argo-node"
    SUMMARY="$MASKED_DIR/summary.txt"; CLASH_FILE="$MASKED_DIR/clash.yaml"
    mkdir -p "$CONFIG_DIR" "$INSTALL_DIR"
    printf "sentinel\n" >"$MASKED_DIR/dev-null-sentinel"; chmod 600 "$MASKED_DIR/dev-null-sentinel"
    ln -s "$MASKED_DIR/dev-null-sentinel" "$CONFIG_DIR/argo-node.service"
    printf "orig-config\n" >"$CONFIG_DIR/config.json"; chmod 640 "$CONFIG_DIR/config.json"
    ROLLBACK_FILES=("$CONFIG_DIR/argo-node.service" "$CONFIG_DIR/config.json")
    ROLLBACK_SERVICES=(argo-node)
    TMPDIR_WORK="$(mktemp -d)"; chmod 700 "$TMPDIR_WORK"
    source "$MASKED_DIR/fns.sh"
    backup_rollback
    # manifest 必须显式记录类型 l 与链接目标
    awk -F"\t" -v t="$MASKED_DIR/dev-null-sentinel" \
      "\$3==\"l\" && \$5==t {found=1} END{exit !found}" "$TMPDIR_WORK/rollback/manifest" \
      || { echo "manifest 未记录 symlink 类型/目标" >&2; exit 5; }
    # 篡改 manifest 中 symlink 的 mode 为 777：恢复仍须跳过 chmod
    awk -F"\t" "BEGIN{OFS=\"\t\"} \$3==\"l\" {\$4=\"777\"} {print}" \
      "$TMPDIR_WORK/rollback/manifest" >"$TMPDIR_WORK/rollback/manifest.tampered"
    mv "$TMPDIR_WORK/rollback/manifest.tampered" "$TMPDIR_WORK/rollback/manifest"
    # 模拟安装覆盖：masked 链接被普通 unit 文件取代，配置被改
    rm -f "$CONFIG_DIR/argo-node.service"
    printf "# ArgoX-nd managed\n[Service]\n" >"$CONFIG_DIR/argo-node.service"
    printf "new-config\n" >"$CONFIG_DIR/config.json"; chmod 644 "$CONFIG_DIR/config.json"
    INSTALL_ROLLBACK_ARMED=1 INSTALL_SUCCEEDED=0 INSTALL_ROLLBACK_DONE=0 INSTALL_ERROR_LINE=""
    trap on_install_exit EXIT
    die "模拟安装中途失败"
  ' 2>"$_masked_dir/err.log"; then
    : # die 非零退出是预期；下面验恢复结果（子 shell 已退出，文件在 MASKED_DIR）
    true
  else
    cat "$_masked_dir/err.log" >&2; rm -rf "$_masked_dir"
    die "self-test 失败：masked 回滚模拟 die 应非零退出"
  fi
  [[ -L "$_masked_dir/etc/argo-node/argo-node.service" ]] \
    || { cat "$_masked_dir/err.log" >&2; rm -rf "$_masked_dir"; die "self-test 失败：masked unit 回滚后应恢复为符号链接"; }
  [[ "$(readlink "$_masked_dir/etc/argo-node/argo-node.service")" == "$_masked_dir/dev-null-sentinel" ]] \
    || { rm -rf "$_masked_dir"; die "self-test 失败：masked unit 回滚链接目标不正确"; }
  [[ "$(stat -c '%a' "$_masked_dir/dev-null-sentinel")" == 600 ]] \
    || { rm -rf "$_masked_dir"; die "self-test 失败：回滚 chmod 跟随符号链接改了目标权限"; }
  grep -q '^orig-config$' "$_masked_dir/etc/argo-node/config.json" \
    || { rm -rf "$_masked_dir"; die "self-test 失败：masked 回滚时普通文件未恢复"; }
  [[ "$(stat -c '%a' "$_masked_dir/etc/argo-node/config.json")" == 640 ]] \
    || { rm -rf "$_masked_dir"; die "self-test 失败：普通文件权限未恢复 640"; }
  rm -rf "$_masked_dir"
  log "self-test masked unit 完整回滚通过（类型记录/链接重建/不 chmod 目标）"
  _grep_code "apply_sub_perms" || die "self-test 失败：订阅权限统一收放缺失"
  _grep_code "unlink_if_symlink" || die "self-test 失败：凭据文件符号链接防写穿缺失"
  _grep_code "check_install_dirs_not_symlink" || die "self-test 失败：目录符号链接 fail-closed 缺失"
  _grep_code "bbr_backup_exists" || die "self-test 失败：BBR 关闭应按备份记录判断"
  _grep_code '_scen_budget=$((6 \* (_scen_case_timeout + _scen_kill_after)' || die "self-test 失败：场景总预算应含 timeout 宽限"
  _grep_code '"$CONFIG_DIR" "$INSTALL_DIR"' || die "self-test 失败：目录本身应入回滚 manifest"
  # 行为测试：先 on 授予组读、再 off 完整回收（文件 600/目录 700/root:root），
  # 且 off 对符号链接只删链接不改目标。chgrp/chown 打桩记录（自检环境未必
  # 有 argo-sub 组），chmod 用真实文件系统断言组/其他位清零。
  _subperm_dir="$(mktemp -d)"
  sed -n '/^apply_sub_perms()/,/^}/p' "$0" >"$_subperm_dir/fns.sh"
  if ! SUBPERM_DIR="$_subperm_dir" bash -c '
    set -u
    warn() { printf "[!] %s\n" "$*" >&2; }
    CONFIG_DIR="$SUBPERM_DIR/etc/argo-node"; mkdir -p "$CONFIG_DIR"
    chgrp() { echo "chgrp $*" >>"$SUBPERM_DIR/calls"; }
    chown() { echo "chown $*" >>"$SUBPERM_DIR/calls"; }
    source "$SUBPERM_DIR/fns.sh"
    for f in sub.txt clash.yaml sub.env; do echo secret >"$CONFIG_DIR/$f"; chmod 644 "$CONFIG_DIR/$f"; done
    chmod 755 "$CONFIG_DIR"
    apply_sub_perms on || exit 11
    [[ "$(stat -c %a "$CONFIG_DIR")" == 750 ]] || exit 12
    for f in sub.txt clash.yaml sub.env; do [[ "$(stat -c %a "$CONFIG_DIR/$f")" == 640 ]] || exit 13; done
    apply_sub_perms off || exit 14
    [[ "$(stat -c %a "$CONFIG_DIR")" == 700 ]] || exit 15
    for f in sub.txt clash.yaml sub.env; do [[ "$(stat -c %a "$CONFIG_DIR/$f")" == 600 ]] || exit 16; done
    grep -q "chown root:root $CONFIG_DIR\$" "$SUBPERM_DIR/calls" || exit 17
    grep -q "chown root:root $CONFIG_DIR/sub.txt" "$SUBPERM_DIR/calls" || exit 18
    grep -q "chown root:root $CONFIG_DIR/clash.yaml" "$SUBPERM_DIR/calls" || exit 19
    grep -q "chown root:root $CONFIG_DIR/sub.env" "$SUBPERM_DIR/calls" || exit 20
    printf "sentinel\n" >"$SUBPERM_DIR/target"; chmod 644 "$SUBPERM_DIR/target"
    rm -f "$CONFIG_DIR/sub.env"; ln -s "$SUBPERM_DIR/target" "$CONFIG_DIR/sub.env"
    apply_sub_perms off || exit 21
    [[ ! -e "$CONFIG_DIR/sub.env" && ! -L "$CONFIG_DIR/sub.env" ]] || exit 22
    [[ "$(stat -c %a "$SUBPERM_DIR/target")" == 644 ]] || exit 23
    grep -q "^sentinel$" "$SUBPERM_DIR/target" || exit 24
  ' 2>"$_subperm_dir/err.log"; then
    cat "$_subperm_dir/err.log" >&2; rm -rf "$_subperm_dir"
    die "self-test 失败：SUB on->off 权限回收行为测试"
  fi
  rm -rf "$_subperm_dir"
  log "self-test SUB 权限回收通过（on 750/640 -> off 700/600 root:root，链接不写穿）"
  # 故障注入：CONFIG_DIR/INSTALL_DIR 为符号链接时必须 fail-closed，
  # 且 apply_sub_perms off 不跟随改目标目录/文件权限与内容。
  _dirlink_dir="$(mktemp -d)"
  sed -n '/^check_install_dirs_not_symlink()/,/^}/p' "$0" >"$_dirlink_dir/fns.sh"
  sed -n '/^apply_sub_perms()/,/^}/p' "$0" >>"$_dirlink_dir/fns.sh"
  if ! DIRLINK_DIR="$_dirlink_dir" bash -c '
    set -u
    warn() { printf "[!] %s\n" "$*" >&2; }
    mkdir -p "$DIRLINK_DIR/real-config" "$DIRLINK_DIR/real-install"
    printf "secret\n" >"$DIRLINK_DIR/real-config/sub.txt"; chmod 640 "$DIRLINK_DIR/real-config/sub.txt"
    chmod 750 "$DIRLINK_DIR/real-config"
    ln -s "$DIRLINK_DIR/real-config" "$DIRLINK_DIR/config-link"
    ln -s "$DIRLINK_DIR/real-install" "$DIRLINK_DIR/install-link"
    CONFIG_DIR="$DIRLINK_DIR/config-link"; INSTALL_DIR="$DIRLINK_DIR/real-install"
    source "$DIRLINK_DIR/fns.sh"
    if check_install_dirs_not_symlink 2>/dev/null; then exit 11; fi
    if apply_sub_perms off 2>/dev/null; then exit 12; fi
    [[ "$(stat -c %a "$DIRLINK_DIR/real-config")" == 750 ]] || exit 13
    [[ "$(stat -c %a "$DIRLINK_DIR/real-config/sub.txt")" == 640 ]] || exit 14
    grep -q "^secret$" "$DIRLINK_DIR/real-config/sub.txt" || exit 15
    CONFIG_DIR="$DIRLINK_DIR/real-config"; INSTALL_DIR="$DIRLINK_DIR/install-link"
    if check_install_dirs_not_symlink 2>/dev/null; then exit 16; fi
    INSTALL_DIR="$DIRLINK_DIR/real-install"
    check_install_dirs_not_symlink || exit 17
    CONFIG_DIR="$DIRLINK_DIR/not-exist"
    check_install_dirs_not_symlink || exit 18
  ' 2>"$_dirlink_dir/err.log"; then
    cat "$_dirlink_dir/err.log" >&2; rm -rf "$_dirlink_dir"
    die "self-test 失败：目录符号链接 fail-closed 故障注入"
  fi
  rm -rf "$_dirlink_dir"
  log "self-test 目录符号链接 fail-closed 通过（拒绝继续/目标权限内容不变）"
  # 行为测试：目录入 manifest——已有目录回滚恢复模式/属主，安装前不存在的
  # 目录回滚后删除（文件条目先删、目录条目最后）。
  _dirmf_dir="$(mktemp -d)"
  sed -n '/^backup_rollback()/,/^check_install_dirs_not_symlink/p' "$0" | sed '$d' >"$_dirmf_dir/fns.sh"
  if ! DIRMF_DIR="$_dirmf_dir" bash -c '
    set -u
    log() { :; }; warn() { printf "[!] %s\n" "$*" >&2; }
    die() { printf "[x] %s\n" "$*" >&2; exit 1; }
    backup_unit_takeover() { :; }
    systemctl() { case "$1" in is-enabled) echo disabled;; is-active) echo inactive;; show) echo "";; *) return 0;; esac; }
    sysctl() { echo testvalue; }
    crontab() { return 1; }
    CONFIG_DIR="$DIRMF_DIR/etc/argo-node"; INSTALL_DIR="$DIRMF_DIR/usr/local/argo-node"
    SUMMARY="$DIRMF_DIR/summary.txt"; CLASH_FILE="$DIRMF_DIR/clash.yaml"
    mkdir -p "$CONFIG_DIR" "$INSTALL_DIR"; chmod 750 "$CONFIG_DIR"
    printf "orig\n" >"$CONFIG_DIR/config.json"; chmod 600 "$CONFIG_DIR/config.json"
    ROLLBACK_FILES=("$CONFIG_DIR/config.json" "$CONFIG_DIR" "$INSTALL_DIR")
    ROLLBACK_SERVICES=(argo-node)
    TMPDIR_WORK="$(mktemp -d)"; chmod 700 "$TMPDIR_WORK"
    source "$DIRMF_DIR/fns.sh"
    backup_rollback
    awk -F"\t" -v p="$CONFIG_DIR" "\$6==p && \$3==\"d\" && \$4==\"750\" && \$7 ~ /:/ {found=1} END{exit !found}" \
      "$TMPDIR_WORK/rollback/manifest" || { echo "manifest 未记录目录类型/模式/属主" >&2; exit 5; }
    # 模拟订阅 on 改目录组权限 + 改配置后中途失败
    chmod 755 "$CONFIG_DIR"; printf "new\n" >"$CONFIG_DIR/config.json"
    INSTALL_ROLLBACK_ARMED=1 INSTALL_SUCCEEDED=0 INSTALL_ROLLBACK_DONE=0 INSTALL_ERROR_LINE=""
    trap on_install_exit EXIT
    die "模拟安装中途失败"
  ' 2>"$_dirmf_dir/err.log"; then
    : # die 非零退出是预期，下面验恢复结果
  else
    cat "$_dirmf_dir/err.log" >&2; rm -rf "$_dirmf_dir"
    die "self-test 失败：目录 manifest 回滚模拟 die 应非零退出"
  fi
  [[ "$(stat -c %a "$_dirmf_dir/etc/argo-node")" == 750 ]] \
    || { cat "$_dirmf_dir/err.log" >&2; rm -rf "$_dirmf_dir"; die "self-test 失败：回滚未恢复目录权限 750"; }
  grep -q '^orig$' "$_dirmf_dir/etc/argo-node/config.json" \
    || { rm -rf "$_dirmf_dir"; die "self-test 失败：目录回滚时文件未恢复"; }
  rm -rf "$_dirmf_dir"
  _dirmf2_dir="$(mktemp -d)"
  sed -n '/^backup_rollback()/,/^check_install_dirs_not_symlink/p' "$0" | sed '$d' >"$_dirmf2_dir/fns.sh"
  if ! DIRMF_DIR="$_dirmf2_dir" bash -c '
    set -u
    log() { :; }; warn() { printf "[!] %s\n" "$*" >&2; }
    die() { printf "[x] %s\n" "$*" >&2; exit 1; }
    backup_unit_takeover() { :; }
    systemctl() { case "$1" in is-enabled) echo disabled;; is-active) echo inactive;; show) echo "";; *) return 0;; esac; }
    sysctl() { echo testvalue; }
    crontab() { return 1; }
    CONFIG_DIR="$DIRMF_DIR/etc/argo-node"; INSTALL_DIR="$DIRMF_DIR/usr/local/argo-node"
    SUMMARY="$DIRMF_DIR/summary.txt"; CLASH_FILE="$DIRMF_DIR/clash.yaml"
    ROLLBACK_FILES=("$CONFIG_DIR/config.json" "$CONFIG_DIR")
    ROLLBACK_SERVICES=(argo-node)
    TMPDIR_WORK="$(mktemp -d)"; chmod 700 "$TMPDIR_WORK"
    source "$DIRMF_DIR/fns.sh"
    backup_rollback
    mkdir -p "$CONFIG_DIR"; printf "new\n" >"$CONFIG_DIR/config.json"
    INSTALL_ROLLBACK_ARMED=1 INSTALL_SUCCEEDED=0 INSTALL_ROLLBACK_DONE=0 INSTALL_ERROR_LINE=""
    trap on_install_exit EXIT
    die "模拟安装中途失败"
  ' 2>"$_dirmf2_dir/err.log"; then
    : # die 非零退出是预期，下面验恢复结果
  else
    cat "$_dirmf2_dir/err.log" >&2; rm -rf "$_dirmf2_dir"
    die "self-test 失败：不存在目录回滚模拟 die 应非零退出"
  fi
  [[ ! -e "$_dirmf2_dir/etc/argo-node" ]] \
    || { cat "$_dirmf2_dir/err.log" >&2; rm -rf "$_dirmf2_dir"; die "self-test 失败：回滚未删除安装新建的空目录"; }
  rm -rf "$_dirmf2_dir"
  log "self-test 目录 manifest 回滚通过（已有目录恢复权限/新建空目录删除）"
  # 行为测试：BBR conf 已被外部删除、只剩备份记录时仍恢复运行参数；
  # 备份无有效值时失败并保留备份；无备份时 bbr_backup_exists 为假。
  _bbr_dir="$(mktemp -d)"
  sed -n '/^BBR_CONF=/,/^do_uninstall()/p' "$0" | sed '$d' >"$_bbr_dir/fns.sh"
  if ! BBR_TEST_DIR="$_bbr_dir" bash -c '
    set -u
    log() { :; }; warn() { printf "[!] %s\n" "$*" >&2; }
    die() { printf "[x] %s\n" "$*" >&2; exit 1; }
    sysctl() { echo "sysctl $*" >>"$BBR_TEST_DIR/calls"; return 0; }
    CONFIG_DIR="$BBR_TEST_DIR/etc/argo-node"; mkdir -p "$CONFIG_DIR"
    source "$BBR_TEST_DIR/fns.sh"
    BBR_CONF="$BBR_TEST_DIR/99-argo-node-bbr.conf"   # conf 不存在（已被外部删除）
    printf "tcp_congestion_control=cubic\ndefault_qdisc=fq_codel\n" >"$CONFIG_DIR/bbr-prev.txt"
    bbr_backup_exists || exit 11
    restore_bbr_prev || exit 12
    grep -q "net.ipv4.tcp_congestion_control=cubic" "$BBR_TEST_DIR/calls" || exit 13
    grep -q "net.core.default_qdisc=fq_codel" "$BBR_TEST_DIR/calls" || exit 14
    [[ ! -f "$CONFIG_DIR/bbr-prev.txt" ]] || exit 15
    printf "tcp_congestion_control=\ndefault_qdisc=\n" >"$CONFIG_DIR/bbr-prev.txt"
    if restore_bbr_prev 2>/dev/null; then exit 16; fi
    [[ -f "$CONFIG_DIR/bbr-prev.txt" ]] || exit 17
    rm -f "$CONFIG_DIR/bbr-prev.txt"
    if bbr_backup_exists; then exit 18; fi
  ' 2>"$_bbr_dir/err.log"; then
    cat "$_bbr_dir/err.log" >&2; rm -rf "$_bbr_dir"
    die "self-test 失败：BBR 备份记录判断/恢复行为测试"
  fi
  rm -rf "$_bbr_dir"
  log "self-test BBR 备份判断通过（conf 缺失仍恢复/无效备份保留/无备份跳过）"
  # 快照前不 apt：backup_rollback 调用须在安装流程 apt-get install 之前
  _snap_line="$(grep -n '^backup_rollback$' "$0" | cut -d: -f1)"
  _apt_line="$(grep -n '^apt-get install' "$0" | head -1 | cut -d: -f1)"
  [[ -n "$_snap_line" && -n "$_apt_line" && "$_snap_line" -lt "$_apt_line" ]] \
    || die "self-test 失败：回滚快照应在 apt 安装之前"
  # SUB off 早期回收：主流程第一次 apply_sub_perms off 须在快照之后、apt
  # 之前（不依赖后续条件），且末尾幂等复查仍在（共两次调用）
  _suboff_lines="$(grep -n '^  apply_sub_perms off || die' "$0" | cut -d: -f1)"
  [[ "$(printf '%s\n' "$_suboff_lines" | wc -l)" == 2 ]] \
    || die "self-test 失败：SUB off 回收应早期+末尾各一次"
  _suboff_first="$(printf '%s\n' "$_suboff_lines" | head -1)"
  [[ "$_suboff_first" -gt "$_snap_line" && "$_suboff_first" -lt "$_apt_line" ]] \
    || die "self-test 失败：SUB off 早期回收应在快照后 apt 前（snap $_snap_line, suboff $_suboff_first, apt $_apt_line）"
  _grep_code "warp-reg-pending" || die "self-test 失败：WARP 中间状态持久化缺失"
  _grep_code "unit-orig" || die "self-test 失败：unit 接管持久备份缺失"
  _grep_code "_dns_query_ok" || die "self-test 失败：DNS 查询失败应停修改"
  _grep_code "valid_domain" || die "self-test 失败：域名 label 校验缺失"
  _grep_code "argo-node-rollback" || die "self-test 失败：回滚失败应保留快照目录"
  _grep_code "_keep_backups" || die "self-test 失败：卸载恢复失败应保留备份"
  _grep_code "unit-orig/\$svc.state" || _grep_code 'unit-orig/$svc.state' || die "self-test 失败：unit 原服务状态记录缺失"
  _grep_code "DNS 复查未确认" || die "self-test 失败：DNS 完成复查缺失"
  _grep_code "停止 enroll" || die "self-test 失败：WARP pending 保存失败应停 enroll"
  _grep_code "total timeout" || die "self-test 失败：场景 429 应有总超时"
  _grep_code "_rate_cleanup" || die "self-test 失败：订阅限流应增量清理"
  _grep_code "BoundedSemaphore(128)" || die "self-test 失败：分流代理应有连接上限"
  _grep_code "卸载未完全成功" || die "self-test 失败：卸载失败不应谎报完成"
  _grep_code "_remove_own_unit" || die "self-test 失败：模式切换应清脚本旧 unit"
  _grep_code "供应链校验边界" || die "self-test 失败：供应链校验边界说明缺失"
  _grep_code "sha256sum" || die "self-test 失败：Geodata 应校验 .sha256sum"
  _grep_code "cloudflared 未能取得上游校验和" || die "self-test 失败：cloudflared 校验缺失应明示"
  _grep_code "root_cron=not-modified-by-script" || die "self-test 失败：crontab 不修改策略未记录"
  _grep_code "masked unit 是指向 /dev/null 的符号链接" || die "self-test 失败：masked unit 符号链接备份缺失"
  _grep_code "external-dns-originals" || die "self-test 失败：CF 多条 DNS 记录快照缺失"
  _grep_code "_scen_deadline" || die "self-test 失败：场景总超时缺失"
  _grep_code "sub server exited early" || die "self-test 失败：场景进程存活检查缺失"
  _grep_code "ftype=l" || die "self-test 失败：manifest 应记录符号链接类型"
  _grep_code "符号链接按记录目标重建" || die "self-test 失败：回滚符号链接应按目标重建不 chmod"
  _grep_code "_elapsed_ms" || die "self-test 失败：场景应独立记录耗时"
  _grep_code "耗时.*退出码" || die "self-test 失败：场景应记录耗时与退出码"
  if _grep_code_e 'crontab[[:space:]]+(-[a-z]*[er]|/)'; then die "self-test 失败：不应整表写回 crontab（会覆盖外部修改）"; fi
  if _grep_code "/usr/local/bin/[a-z]"; then die "self-test 失败：本项目不应写 ops 命令到 /usr/local/bin"; fi
  if _grep_code "iptable[s]"; then die "self-test 失败：本项目不应有 hop/iptables 逻辑"; fi
  bash -n "$0"
  log "self-test 通过：Xray 配置、路由、Geodata、warp-masque 出站、订阅链接、Clash 配置、订阅短链服务、语法均正常"
  exit 0
fi

# ---------- 收集输入 ----------
prompt() { # $1=变量名 $2=提示 $3=默认值
  local var="$1" text="$2" def="${3:-}" val=""
  if [[ -n "${!var:-}" ]]; then return; fi
  if [[ -t 0 ]]; then
    ui_ask "$text"
    [[ -n "$def" ]] && printf ' %s[%s]%s' "$C_GREEN" "$def" "$C_RESET"
    printf ': '
    read -r val || true
  fi
  printf -v "$var" '%s' "${val:-$def}"
}
prompt_secret() { # $1=变量名 $2=提示
  local var="$1" text="$2" val=""
  if [[ -n "${!var:-}" ]]; then return; fi
  if [[ -t 0 ]]; then
    ui_ask "$text"
    printf ' %s（直接回车跳过）%s: ' "$C_DIM" "$C_RESET"
    read -r -s val || true
    echo
  fi
  printf -v "$var" '%s' "$val"
}
prompt_yn() { # $1=变量名 $2=标题 $3=y说明 $4=n说明 $5=y时值 $6=n时值 $7=默认 y|n（默认 y）
  local var="$1" text="$2" ytext="$3" ntext="$4" yval="$5" nval="$6" def="${7:-y}" val=""
  if [[ -n "${!var:-}" ]]; then return; fi
  if [[ -t 0 ]]; then
    while true; do
      ui_ask "$text"
      if [[ "$def" == y ]]; then
        printf '  %s[y]%s %s %s（默认）%s  %s[n]%s %s: ' \
          "$C_GREEN" "$C_RESET" "$ytext" "$C_GREEN" "$C_RESET" \
          "$C_YELLOW" "$C_RESET" "$ntext"
      else
        printf '  %s[y]%s %s  %s[n]%s %s %s（默认）%s: ' \
          "$C_GREEN" "$C_RESET" "$ytext" \
          "$C_YELLOW" "$C_RESET" "$ntext" "$C_GREEN" "$C_RESET"
      fi
      read -r val || true
      case "${val:-$def}" in
        y|Y) printf -v "$var" '%s' "$yval"; return ;;
        n|N) printf -v "$var" '%s' "$nval"; return ;;
        *) printf '  %s请输入 y 或 n%s\n' "$C_RED" "$C_RESET" ;;
      esac
    done
  fi
  if [[ "$def" == y ]]; then printf -v "$var" '%s' "$yval"; else printf -v "$var" '%s' "$nval"; fi
}


# ---------- 首菜单 ----------
do_system_update() {
  [[ $EUID -eq 0 ]] || die "请用 root 运行：sudo bash $0"
  log "系统更新（apt update && apt upgrade -y）"
  DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y -qq \
    || warn "系统更新未完全成功"
  log "系统更新完成"
}
BBR_CONF="/etc/sysctl.d/99-argo-node-bbr.conf"
BBR_MARKER="# ArgoX-nd managed"
bbr_conf_is_ours() { [[ -f "$BBR_CONF" && "$(head -1 "$BBR_CONF" 2>/dev/null)" == "$BBR_MARKER" ]]; }
# BBR 关闭/卸载的恢复判断看备份记录，不只看 conf 是否存在：conf 被外部
# 删除但 bbr-prev.txt 还在时，运行参数仍须按备份恢复。
bbr_backup_exists() { [[ -f "$CONFIG_DIR/bbr-prev.txt" || -f "$CONFIG_DIR/bbr-conf-orig.txt" ]]; }
backup_bbr_prev() { # 备份失败返回非零，调用方不得继续覆盖用户原文件
  mkdir -p "$CONFIG_DIR" || return 1
  # 同名文件无所有权标记 = 用户自己的，先完整备份再覆盖，restore 时还原
  if [[ -f "$BBR_CONF" ]] && ! bbr_conf_is_ours && [[ ! -f "$CONFIG_DIR/bbr-conf-orig.txt" ]]; then
    cp -a "$BBR_CONF" "$CONFIG_DIR/bbr-conf-orig.txt" || return 1
    log "检测到用户原有 $BBR_CONF（无脚本标记），已备份，卸载/关闭 BBR 时还原"
  fi
  if [[ ! -f "$CONFIG_DIR/bbr-prev.txt" ]]; then
    {
      echo "tcp_congestion_control=$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || true)" # 读失败留空，回滚跳过不猜值
      echo "default_qdisc=$(sysctl -n net.core.default_qdisc 2>/dev/null || true)"
    } >"$CONFIG_DIR/bbr-prev.txt" || return 1
  fi
}
write_bbr_conf() {
  local _cc _qd
  _cc="$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || true)"
  _qd="$(sysctl -n net.core.default_qdisc 2>/dev/null || true)"
  if [[ -z "$_cc" || -z "$_qd" ]]; then
    warn "读不到 BBR 原始运行参数（congestion/qdisc），跳过写入 BBR，避免改后无法可靠恢复"
    return 1
  fi
  backup_bbr_prev || { warn "BBR 原始状态备份失败，跳过写入 BBR，不覆盖用户原文件"; return 1; }
  atomic_cat "$BBR_CONF" 644 <<SYSCTL_EOF || { warn "BBR 配置写入失败"; restore_bbr_prev >/dev/null 2>&1 || true; return 1; }
$BBR_MARKER
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
SYSCTL_EOF
  # 应用失败就撤掉刚写的 conf（还原原文件/参数），不留重启后才生效的半成品
  sysctl -p "$BBR_CONF" >/dev/null 2>&1 || { warn "BBR sysctl 应用失败，已撤回 BBR 配置"; restore_bbr_prev || warn "撤回 BBR 配置未完全成功，备份已保留"; return 1; }
}
do_bbr() {
  [[ $EUID -eq 0 ]] || die "请用 root 运行：sudo bash $0"
  if write_bbr_conf; then
    log "BBR 已开启（当前 $(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo 未知)）"
  else
    warn "BBR 未开启（见上方原因）"
  fi
}
restore_bbr_prev() { # 还原 orig/原始参数；任一步失败保留备份文件并返回非零，不谎报成功
  local _did=0 _fails=()
  if [[ -f "$CONFIG_DIR/bbr-conf-orig.txt" ]]; then
    # 原子恢复：先复制到同目录临时文件并校验，再 mv 替换；失败保留原备份与现文件
    local _bbr_tmp="$BBR_CONF.tmp.$$"
    if cp -a "$CONFIG_DIR/bbr-conf-orig.txt" "$_bbr_tmp" && cmp -s "$CONFIG_DIR/bbr-conf-orig.txt" "$_bbr_tmp" && mv -f "$_bbr_tmp" "$BBR_CONF"; then _did=1
    else rm -f "$_bbr_tmp"; _fails+=("还原用户 BBR 原文件失败: $BBR_CONF"); fi
  elif bbr_conf_is_ours; then
    rm -f "$BBR_CONF" && _did=1 || _fails+=("删脚本 BBR conf 失败: $BBR_CONF")
  fi
  if [[ -f "$CONFIG_DIR/bbr-prev.txt" ]]; then
    local _cc _qd
    _cc="$(sed -n 's/^tcp_congestion_control=//p' "$CONFIG_DIR/bbr-prev.txt" | head -1)"
    _qd="$(sed -n 's/^default_qdisc=//p' "$CONFIG_DIR/bbr-prev.txt" | head -1)"
    # 备份文件在但两项都空 = 无有效记录：不能当恢复成功删掉，保留并告警
    if [[ -z "$_cc" && -z "$_qd" ]]; then
      _fails+=("bbr-prev.txt 无有效原始参数（congestion/qdisc 均空），未恢复运行参数")
    fi
    if [[ -n "$_cc" ]]; then
      sysctl -w "net.ipv4.tcp_congestion_control=$_cc" >/dev/null 2>&1 \
        || _fails+=("恢复 congestion=$_cc 失败")
    fi
    if [[ -n "$_qd" ]]; then
      sysctl -w "net.core.default_qdisc=$_qd" >/dev/null 2>&1 \
        || _fails+=("恢复 qdisc=$_qd 失败")
    fi
    _did=1
  fi
  # 还原了用户 orig conf 时按其内容生效
  if [[ -f "$BBR_CONF" ]] && ! bbr_conf_is_ours; then
    sysctl -p "$BBR_CONF" >/dev/null 2>&1 || _fails+=("应用用户 BBR 原文件失败: $BBR_CONF")
  fi
  if (( ${#_fails[@]} > 0 )); then
    local _x; for _x in "${_fails[@]}"; do warn "BBR 恢复失败: $_x"; done
    warn "BBR 原始备份保留在 $CONFIG_DIR/bbr-prev.txt 与 bbr-conf-orig.txt，未删除，可修复后重试"
    return 1
  fi
  # 全部成功才删备份；无记录/非脚本所有 = 无事可做，也算成功（不误报失败）
  rm -f "$CONFIG_DIR/bbr-prev.txt" "$CONFIG_DIR/bbr-conf-orig.txt"
  return 0
}
do_uninstall() {
  [[ $EUID -eq 0 ]] || die "请用 root 运行：sudo bash $0"
  # 复用已有 Tunnel 安装时写了标记：cloudflared 是原有服务，卸载不删
  local reused=0 _cf_owned=0
  [[ -f /etc/argo-node/reused-tunnel ]] && reused=1
  [[ -f /etc/argo-node/cloudflared-owned ]] && grep -q '^owned=1$' /etc/argo-node/cloudflared-owned && _cf_owned=1
  if [[ "$reused" == 1 ]]; then
    echo "将删除：服务 argo-node / argo-node-sub / argo-dispatch / argo-quick-tunnel、/usr/local/argo-node、/etc/argo-node、汇总与 Clash 配置、BBR 配置"
    echo "检测到复用已有 Tunnel：保留 cloudflared 服务与 /etc/cloudflared 不动"
  else
    echo "将删除：服务 argo-node / argo-node-sub / argo-dispatch / argo-quick-tunnel、cloudflared 服务及 /etc/cloudflared（含 token 配置）、/usr/local/argo-node、/etc/argo-node、汇总与 Clash 配置、BBR 配置"
  fi
  echo "Cloudflare 面板里的 Tunnel 与路由要自己删"
  local ans=""
  read -r -p "输入 yes 确认删除: " ans || true
  [[ "$ans" == yes ]] || { echo "已取消"; return; }
  if ! check_install_dirs_not_symlink; then
    warn "卸载中止：先人工处理上面的目录符号链接（换回真实目录）再卸载，避免误删链接目标内容"
    return 1
  fi
  local svc _keep_backups=0
  _unit_restore_state() { # $1=svc：按 unit-orig 状态记录恢复 enabled/active；失败返回非零保留备份
    local _svc="$1" _st="/etc/argo-node/unit-orig/$1.state" _en _ac _rc=0
    [[ -f "$_st" ]] || { echo "警告：无 $_svc 原服务状态记录（旧版备份），只恢复 unit 文件"; return 0; }
    _en="$(sed -n 's/^enabled=//p' "$_st" | head -1)"
    _ac="$(sed -n 's/^active=//p' "$_st" | head -1)"
    case "$_en" in
      enabled) systemctl enable "$_svc" >/dev/null 2>&1 || _rc=1 ;;
      enabled-runtime) systemctl enable --runtime "$_svc" >/dev/null 2>&1 || _rc=1 ;;
      disabled) systemctl disable "$_svc" >/dev/null 2>&1 || _rc=1 ;;
      masked) # 已恢复为 ->/dev/null 链接即已 masked，mask 命令对已存在文件会失败
        if [[ -L "/etc/systemd/system/$_svc.service" && "$(readlink "/etc/systemd/system/$_svc.service")" == /dev/null ]]; then :
        else systemctl mask "$_svc" >/dev/null 2>&1 || _rc=1; fi ;;
      masked-runtime) systemctl mask --runtime "$_svc" >/dev/null 2>&1 || _rc=1 ;;
      linked|linked-runtime|static|indirect) : ;; # 链接/静态状态随 unit 文件恢复，不强行改
      *) echo "警告：$_svc 原 enabled 状态 $_en 无法精确恢复"; _rc=1 ;;
    esac
    case "$_ac" in
      active) systemctl start "$_svc" >/dev/null 2>&1 || _rc=1 ;;
      inactive) systemctl stop "$_svc" >/dev/null 2>&1 || _rc=1 ;;
      *) echo "警告：$_svc 原 active 状态 $_ac 无法精确恢复"; _rc=1 ;;
    esac
    return $_rc
  }
  _uninstall_one_unit() { # $1=svc：只删带标记的脚本 unit；有原备份则还原文件+状态，失败保留备份
    local _svc="$1" _f="/etc/systemd/system/$1.service"
    if [[ -e "/etc/argo-node/unit-orig/$_svc.service" || -L "/etc/argo-node/unit-orig/$_svc.service" ]]; then
      systemctl disable --now "$_svc" >/dev/null 2>&1 || true
      # 先删现文件再 cp -a：备份是 masked 符号链接时不能写穿到 /dev/null
      rm -f "$_f"
      if cp -a "/etc/argo-node/unit-orig/$_svc.service" "$_f"; then
        systemctl daemon-reload >/dev/null 2>&1 || true
        if _unit_restore_state "$_svc"; then
          echo "已还原安装前原有 $_svc.service 及服务状态"
        else
          echo "警告：$_svc 原服务状态恢复失败，备份保留在 /etc/argo-node/unit-orig/"; _keep_backups=1
        fi
      else
        echo "警告：还原原有 $_svc.service 失败，备份保留在 /etc/argo-node/unit-orig/"; _keep_backups=1
      fi
    elif [[ -f "$_f" ]] && grep -q '^# ArgoX-nd managed$' "$_f"; then
      systemctl disable --now "$_svc" >/dev/null 2>&1 || true
      rm -f "$_f"
    elif [[ -f "$_f" ]]; then
      echo "保留非脚本所有的 $_svc.service（无标记且无接管备份，不删除不停用）"
    fi
  }
  for svc in argo-node argo-node-sub argo-dispatch argo-quick-tunnel; do
    _uninstall_one_unit "$svc"
  done
  if [[ "$reused" == 0 ]]; then
    _uninstall_one_unit cloudflared
  fi
  systemctl daemon-reload >/dev/null 2>&1 || { echo "警告：systemctl daemon-reload 失败"; _keep_backups=1; }
  # 复用 Tunnel 时 cloudflared 原 unit 备份若存在（旧安装接管过）不能随目录删掉
  if [[ "$reused" == 1 && ( -e /etc/argo-node/unit-orig/cloudflared.service || -L /etc/argo-node/unit-orig/cloudflared.service ) ]]; then
    echo "警告：保留 cloudflared 原 unit 备份（复用模式未还原）"
    _keep_backups=1
  fi
  local _bbr_ok=1 _bbr_had=0
  { bbr_conf_is_ours || bbr_backup_exists; } && _bbr_had=1
  restore_bbr_prev || _bbr_ok=0
  rm -rf /usr/local/argo-node
  if [[ "$_keep_backups" == 1 || ( "$_bbr_ok" == 0 && ( -f /etc/argo-node/bbr-prev.txt || -f /etc/argo-node/bbr-conf-orig.txt ) ) ]]; then
    echo "警告：有恢复未成功，保留 /etc/argo-node 下恢复备份（unit-orig/ 与 BBR 备份），其余配置已删；修复后可手动恢复再删该目录"
    find /etc/argo-node -mindepth 1 -maxdepth 1 ! -name 'unit-orig' ! -name 'bbr-prev.txt' ! -name 'bbr-conf-orig.txt' -exec rm -rf {} + 2>/dev/null || true
  else
    [[ "$_bbr_had" == 0 ]] && echo "无 BBR 原始记录且配置非脚本所有，不动 BBR 配置与当前参数"
    rm -rf /etc/argo-node
  fi
  if [[ "$reused" == 0 ]]; then
    # /etc/cloudflared 所有权看安装记录：脚本创建才整目录删；预先存在或
    # 无记录（旧版）只保留并提示，不误删用户自己的 Tunnel 配置/凭据
    if [[ "$_cf_owned" == 1 ]]; then
      rm -rf /etc/cloudflared
    elif [[ -d /etc/cloudflared ]]; then
      echo "保留 /etc/cloudflared（无脚本所有权记录或安装前已存在；确认无用后手动删）"
    fi
  fi
  # apt 源曾被脚本临时禁用（.bak-argo）且现无 .list：卸载时恢复，不留禁用状态
  if [[ ! -f /etc/apt/sources.list.d/cloudflared.list && -f /etc/apt/sources.list.d/cloudflared.list.bak-argo ]]; then
    mv /etc/apt/sources.list.d/cloudflared.list.bak-argo /etc/apt/sources.list.d/cloudflared.list \
      && echo "已恢复被临时禁用的 cloudflared apt 源" \
      || echo "警告：cloudflared apt 源备份恢复失败，保留 .bak-argo"
  fi
  rm -f /usr/ArgoX-nd-summary.txt /usr/ArgoX-nd-clash.yaml
  if [[ "$_keep_backups" == 1 || "$_bbr_ok" == 0 ]]; then
    warn "卸载未完全成功：有恢复失败，备份已保留（见上方路径），修复后手动恢复再删；面板 Tunnel 自己删"
    return 1
  fi
  log "卸载完成（面板 Tunnel 自己删）"
}
do_reboot() {
  [[ $EUID -eq 0 ]] || die "请用 root 运行：sudo bash $0"
  local ans=""
  read -r -p "确认重启系统？输入 yes 重启: " ans || true
  [[ "$ans" == yes ]] || { echo "已取消"; return; }
  log "系统重启中…"
  reboot
}
if [[ -t 0 && "$DRY_RUN" == 0 && -z "${ASSUME_YES:-}" && -z "${MENU:-}" ]]; then
  while true; do
    ui_title "VLESS+WS / VLESS+XHTTP（Argo，无面板）"
    ui_opt 1 "系统更新" "" "" "$C_CYAN"
    ui_opt 2 "安装 BBR" "" "" "$C_CYAN"
    ui_opt 3 "安装节点" "" "默认" "$C_GREEN"
    ui_opt 4 "卸载节点" "" "" "$C_RED"
    ui_opt 5 "系统重启" "" "" "$C_YELLOW"
    ui_opt 0 "退出" "" "" "$C_YELLOW"
    ui_line
    ui_ask "输入 1/2/3/4/5/0"
    printf ' %s[3]%s: ' "$C_GREEN" "$C_RESET"
    read -r _menu_ans || true
    case "${_menu_ans:-3}" in
      1) do_system_update ;;
      2) do_bbr ;;
      3) break ;;
      4) do_uninstall || warn "卸载未完全成功，见上方保留的备份路径" ;;
      5) do_reboot ;;
      0) exit 0 ;;
      *) printf '  %s只能选 1/2/3/4/5/0，重新输入%s\n' "$C_RED" "$C_RESET" ;;
    esac
  done
fi

ui_title "Argo 节点搭建（无面板，WS + XHTTP）"
prompt_yn TUNNEL_MODE "隧道模式" "固定隧道（自有域名 + token）" "临时隧道（trycloudflare 随机域名）" "fixed" "quick"
case "$TUNNEL_MODE" in fixed|quick) ;; *) die "TUNNEL_MODE 只能是 fixed/quick" ;; esac
CF_AUTO=0; CF_AUTO_OK=0; REUSED_TUNNEL=0; EXISTING_TUNNEL_ID=""
if [[ "$TUNNEL_MODE" == fixed ]]; then
  EXISTING_TUNNEL_ID="$(detect_existing_tunnel_id)"
  if [[ -n "$EXISTING_TUNNEL_ID" ]]; then
    log "检测到本机已有 cloudflared 在跑（Tunnel $EXISTING_TUNNEL_ID）：复用已有 Tunnel，不新建、不重注册，只合并 Argo 路由"
  fi
  prompt DOMAIN "节点域名（如 node.example.com）" ""
  DOMAIN="${DOMAIN#https://}"; DOMAIN="${DOMAIN#http://}"; DOMAIN="${DOMAIN%/}"
  valid_domain "$DOMAIN" \
    || die "域名格式不对: $DOMAIN（填 Tunnel 公共主机名，如 node.example.com；每段不以连字符开头/结尾）"
  prompt_secret CF_API_TOKEN "Cloudflare API token（Zone Read + DNS Edit + Tunnel Edit，全自动${EXISTING_TUNNEL_ID:+合并路由进已有 Tunnel}${EXISTING_TUNNEL_ID:-建 Tunnel/路由/DNS}）"
  if [[ -n "${CF_API_TOKEN:-}" ]]; then
    if [[ "$DRY_RUN" != 1 ]] && ! command -v curl >/dev/null; then
      warn "缺少 curl，无法查询 Zone/Account ID，全自动不可用：先 apt-get install -y curl 后重跑，或回退手动模式"
      CF_AUTO=0; CF_API_TOKEN=""
    elif [[ "$DRY_RUN" == 1 ]]; then
      CF_AUTO=1
    else
      # Zone ID 与 Account ID 由 token 查域名自动推导，不交互询问
      if [[ -z "${CF_ZONE_ID:-}" || -z "${CF_ACCOUNT_ID:-}" ]]; then
        _zone_name="$DOMAIN"; _zone_resp=""
        while [[ "$_zone_name" == *.* ]]; do
          _zone_resp="$(printf 'header = "Authorization: Bearer %s"\n' "$CF_API_TOKEN" \
            | curl -fsS --max-time 15 -K - \
              "https://api.cloudflare.com/client/v4/zones?name=$_zone_name" 2>/dev/null || true)"
          grep -q '"id"' <<<"$_zone_resp" && break
          _zone_name="${_zone_name#*.}"
        done
        if [[ -z "${CF_ZONE_ID:-}" ]]; then
          CF_ZONE_ID="$(grep -o '"id"[[:space:]]*:[[:space:]]*"[a-f0-9]*"' <<<"$_zone_resp" \
            | head -1 | cut -d'"' -f4 || true)"
        fi
        if [[ -z "${CF_ACCOUNT_ID:-}" ]]; then
          CF_ACCOUNT_ID="$(grep -o '"account"[[:space:]]*:[[:space:]]*{[^}]*}' <<<"$_zone_resp" \
            | grep -o '"id"[[:space:]]*:[[:space:]]*"[a-f0-9]*"' | head -1 | cut -d'"' -f4 || true)"
        fi
      fi
      if [[ -n "${CF_ZONE_ID:-}" && -n "${CF_ACCOUNT_ID:-}" ]]; then
        CF_AUTO=1
        log "Zone/Account ID 自动查询成功，固定隧道全自动"
      else
        warn "查不到 Zone/Account ID（token 权限或域名不在此账号），回退手动模式"
        CF_API_TOKEN=""
      fi
    fi
    if [[ "$CF_AUTO" == 1 && -z "$EXISTING_TUNNEL_ID" ]]; then
      prompt TUNNEL_NAME "Tunnel 名称" "ArgoX-nd-$DOMAIN"
      [[ "$TUNNEL_NAME" =~ ^[A-Za-z0-9._-]+$ ]] || die "Tunnel 名称只能是字母、数字、.、-、_"
    fi
  fi
  if [[ "$CF_AUTO" != 1 && -z "$EXISTING_TUNNEL_ID" ]]; then
    prompt_secret TUNNEL_TOKEN "Cloudflare Tunnel token（手动模式）"
  fi
else
  DOMAIN=""
  TUNNEL_TOKEN=""
  CF_API_TOKEN=""
  log "临时隧道：不用域名和 token，装完生成 trycloudflare 随机域名（服务重启会变）"
fi
prompt_yn CF_PROTOCOL "cloudflared 协议" "http2（默认，稳定）" "quic（快）" "http2" "quic"
case "$CF_PROTOCOL" in quic|http2) ;; *) die "CF_PROTOCOL 只能是 quic/http2" ;; esac
prompt PREFERRED_HOST "优选地址（server，SNI/Host 仍为隧道域名）" "cloudflare.182682.xyz"
prompt PREFERRED_HOST2 "备用优选地址" "www.shopify.com"
for _pref in "$PREFERRED_HOST" "$PREFERRED_HOST2"; do
  [[ "$_pref" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ && "$_pref" != *".."* ]] \
    || die "优选地址格式不对: $_pref（填域名或 IP，不要带端口/协议）"
done

if [[ -z "${NODE_MODE:-}" && -t 0 ]]; then
  ui_title "请选择节点模式"
  ui_opt 1 "单一 VLESS+WebSocket"
  ui_opt 2 "单一 VLESS+XHTTP"
  ui_opt 3 "全选（WS + XHTTP）" "" "默认" "$C_GREEN"
  ui_line
  while true; do
    ui_ask "输入 1/2/3"
    printf ' %s[3]%s: ' "$C_GREEN" "$C_RESET"
    read -r _node_ans || true
    case "${_node_ans:-3}" in
      1) NODE_MODE="ws"; break ;;
      2) NODE_MODE="xhttp"; break ;;
      3) NODE_MODE="both"; break ;;
      *) printf '  %s只能选 1/2/3，重新输入%s\n' "$C_RED" "$C_RESET" ;;
    esac
  done
fi
NODE_MODE="${NODE_MODE:-both}"
case "$NODE_MODE" in both|ws|xhttp) ;; *) die "NODE_MODE 只能是 both/ws/xhttp" ;; esac
NEED_WS=0; [[ "$NODE_MODE" == both || "$NODE_MODE" == ws ]] && NEED_WS=1
NEED_XHTTP=0; [[ "$NODE_MODE" == both || "$NODE_MODE" == xhttp ]] && NEED_XHTTP=1

# ---------- 端口检查与询问 ----------
old_own_ports() { # 旧安装自己的本地端口（config inbounds + 订阅 env）
  if [[ -f "$CONFIG_DIR/config.json" ]] && command -v python3 >/dev/null; then
    python3 - "$CONFIG_DIR/config.json" <<'PYEOF' 2>/dev/null || true
import json, sys
try:
    cfg = json.load(open(sys.argv[1]))
    for ib in cfg.get("inbounds", []):
        print(ib["port"])
except Exception:
    pass
PYEOF
  fi
  [[ -f "$CONFIG_DIR/sub.env" ]] && sed -n 's/^SUB_PORT=//p' "$CONFIG_DIR/sub.env"
  [[ -f "$CONFIG_DIR/dispatch.env" ]] && sed -n 's/^DISPATCH_PORT=//p' "$CONFIG_DIR/dispatch.env"
  return 0
}
port_in_use() { # $1=端口（TCP，只查 127.0.0.1；旧安装自己的端口不算冲突）
  if old_own_ports | grep -qx "$1"; then return 1; fi
  command -v python3 >/dev/null || return 1
  python3 - "$1" <<'PYEOF' 2>/dev/null
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
try:
    s.bind(("127.0.0.1", int(sys.argv[1])))
except OSError:
    sys.exit(0)
s.close()
sys.exit(1)
PYEOF
}
prompt_port() { # $1=变量名 $2=提示 $3=默认值
  local var="$1" text="$2" def="${3:-10001}"
  if [[ -n "${!var:-}" ]]; then return; fi
  while true; do
    prompt "$var" "$text" "$def"
    if [[ "${!var}" =~ ^[0-9]+$ ]] && (( ${!var} >= 1024 && ${!var} <= 65535 )); then
      if port_in_use "${!var}"; then
        printf '  %sTCP %s 已被占用，换一个端口%s\n' "$C_RED" "${!var}" "$C_RESET"
      else
        break
      fi
    else
      printf '  %s端口不合法（1024-65535），重新输入%s\n' "$C_RED" "$C_RESET"
    fi
    printf -v "$var" '%s' ""
    [[ -t 0 ]] || die "$var 不合法或已被占用"
  done
}
[[ "$NEED_WS" == 1 ]] && prompt_port WS_PORT "WS 本地端口（只监听 127.0.0.1）" 10001
[[ "$NEED_XHTTP" == 1 ]] && prompt_port XHTTP_PORT "XHTTP 本地端口（只监听 127.0.0.1）" 10002
WS_PORT="${WS_PORT:-10001}"
XHTTP_PORT="${XHTTP_PORT:-10002}"
if [[ "$NEED_WS" == 1 && "$NEED_XHTTP" == 1 && "$WS_PORT" == "$XHTTP_PORT" ]]; then
  die "WS 与 XHTTP 本地端口不能相同（都是 TCP $WS_PORT）"
fi
WS_PATH="${WS_PATH:-$(rand_alnum 16)}"; WS_PATH="${WS_PATH#/}"; WS_PATH="${WS_PATH%/}"
XHTTP_PATH="${XHTTP_PATH:-$(rand_alnum 16)}"; XHTTP_PATH="${XHTTP_PATH#/}"; XHTTP_PATH="${XHTTP_PATH%/}"
[[ "$WS_PATH" =~ ^[A-Za-z0-9/_-]+$ && "$WS_PATH" != *".."* && "$WS_PATH" != *"//"* ]] || die "WS 路径只能是字母、数字、/、-、_，且不能含 .."
[[ "$XHTTP_PATH" =~ ^[A-Za-z0-9/_-]+$ && "$XHTTP_PATH" != *".."* && "$XHTTP_PATH" != *"//"* ]] || die "XHTTP 路径只能是字母、数字、/、-、_，且不能含 .."
if [[ "$NEED_WS" == 1 && "$NEED_XHTTP" == 1 && "$WS_PATH" == "$XHTTP_PATH" ]]; then
  die "WS 与 XHTTP 路径不能相同（Tunnel 靠路径分流）"
fi
prompt_yn WARP_MODE "出口" "warp-masque" "直连" "warp-masque" "direct"
case "$WARP_MODE" in
  warp-masque|masque) WARP_MODE="warp-masque" ;;
  direct|none|直连) WARP_MODE="direct" ;;
  *) die "出口只能选 warp-masque 或 direct（直连）" ;;
esac
prompt_yn ROUTING_MODE "服务端路由" "完整写入" "不写" "full" "none"
prompt_yn SUB_MODE "订阅短链" "开启" "不开" "on" "off"
if [[ "$SUB_MODE" == on ]]; then
  prompt_port SUB_PORT "订阅本地端口（只监听 127.0.0.1）" 10003
  if [[ -z "${SUB_PATH:-}" && -t 0 ]]; then
    ui_ask "v2rayN 短链路径"
    printf ' %s（自定义输入 / 回车随机生成）%s: ' "$C_DIM" "$C_RESET"
    read -r SUB_PATH || true
  fi
  if [[ -z "${SUB_PATH:-}" ]]; then
    SUB_PATH="$(rand_alnum 16)"
    printf '      %s→ 随机路径: /%s%s\n' "$C_GREEN" "$SUB_PATH" "$C_RESET"
  fi
  SUB_PATH="${SUB_PATH#/}"; SUB_PATH="${SUB_PATH%/}"
  prompt CLASH_SUB_PATH "Clash 短链路径（自定义输入 / 回车默认）" "$SUB_PATH-clash"
  CLASH_SUB_PATH="${CLASH_SUB_PATH#/}"; CLASH_SUB_PATH="${CLASH_SUB_PATH%/}"
fi
if [[ "$TUNNEL_MODE" == quick ]]; then
  prompt_port DISPATCH_PORT "分流本地端口（只监听 127.0.0.1，quick tunnel 转发到这里）" 10000
  if [[ "$DISPATCH_PORT" == "$WS_PORT" || "$DISPATCH_PORT" == "$XHTTP_PORT" ]] \
     || [[ "$SUB_MODE" == on && "$DISPATCH_PORT" == "$SUB_PORT" ]]; then
    die "分流端口不能和节点/订阅本地端口相同"
  fi
fi
XRAY_VERSION="${XRAY_VERSION:-latest}"
for _pv in WS_PORT XHTTP_PORT SUB_PORT DISPATCH_PORT; do
  [[ -n "${!_pv:-}" ]] || continue
  [[ "${!_pv}" =~ ^[0-9]+$ ]] && (( ${!_pv} >= 1024 && ${!_pv} <= 65535 )) \
    || die "$_pv 不合法（1024-65535）: ${!_pv}"
done

case "$ROUTING_MODE" in full|none) ;; *) die "ROUTING_MODE 只能是 full/none" ;; esac
case "$SUB_MODE" in on|off) ;; *) die "SUB_MODE 只能是 on/off" ;; esac
if [[ "$SUB_MODE" == on ]]; then
  [[ "$SUB_PATH" =~ ^[A-Za-z0-9/_-]+$ && "$SUB_PATH" != *".."* && "$SUB_PATH" != *"//"* ]] || die "短链路径只能是字母、数字、/、-、_，且不能含 .."
  [[ "$CLASH_SUB_PATH" =~ ^[A-Za-z0-9/_-]+$ && "$CLASH_SUB_PATH" != *".."* && "$CLASH_SUB_PATH" != *"//"* ]] || die "Clash 短链路径只能是字母、数字、/、-、_，且不能含 .."
  [[ "$SUB_PATH" != "$CLASH_SUB_PATH" ]] || die "两条短链路径不能相同"
  for _p in "$WS_PATH" "$XHTTP_PATH"; do
    [[ "$SUB_PATH" != "$_p" && "$CLASH_SUB_PATH" != "$_p" ]] \
      || die "短链路径不能和节点路径相同"
  done
  if [[ "$NEED_WS" == 1 && "$SUB_PORT" == "$WS_PORT" ]] \
     || [[ "$NEED_XHTTP" == 1 && "$SUB_PORT" == "$XHTTP_PORT" ]]; then
    die "订阅本地端口不能和节点本地端口相同"
  fi
fi
[[ "$XRAY_VERSION" == latest || "$XRAY_VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] \
  || die "XRAY_VERSION 格式应为 latest 或 vX.Y.Z"
NODE_DESC=""
[[ "$NEED_WS" == 1 ]] && NODE_DESC="VLESS+WS 本地 $WS_PORT（路径 /$WS_PATH）"
if [[ "$NEED_XHTTP" == 1 ]]; then
  [[ -n "$NODE_DESC" ]] && NODE_DESC="$NODE_DESC + "
  NODE_DESC="${NODE_DESC}VLESS+XHTTP 本地 $XHTTP_PORT（路径 /$XHTTP_PATH）"
fi

ui_title "搭建计划"
cat <<EOF
  ${C_BOLD}节点${C_RESET}    $([[ "$TUNNEL_MODE" == quick ]] && echo "临时域名（trycloudflare，装完生成）:443" || echo "$DOMAIN:443")（经 Cloudflare Tunnel，本地只监听 127.0.0.1）
  ${C_BOLD}协议${C_RESET}    $NODE_DESC
  ${C_BOLD}出口${C_RESET}    $([[ "$WARP_MODE" == warp-masque ]] && echo "warp-masque（注册 WARP 设备，兜底/STUN 走 WARP，失败回退直连）" || echo "VPS 直连")
  ${C_BOLD}路由${C_RESET}    $ROUTING_MODE（完整 9 条 + Geodata 每天 04:00 自动更新）
  ${C_BOLD}版本${C_RESET}    Xray-core $XRAY_VERSION（官方）
  ${C_BOLD}隧道${C_RESET}    $([[ "$TUNNEL_MODE" == quick ]] && echo "临时隧道 quick tunnel（$CF_PROTOCOL）-> 分流端口 $DISPATCH_PORT（重启域名会变）" || ([[ "$CF_AUTO" == 1 ]] && echo "固定隧道全自动：$([[ -n "$EXISTING_TUNNEL_ID" ]] && echo "复用已有 Tunnel $EXISTING_TUNNEL_ID，合并 Argo 路由（保留原路由）+ CNAME，不重注册 cloudflared" || echo "建 Tunnel ${TUNNEL_NAME:-} + 路径路由 + CNAME + 注册 cloudflared（$CF_PROTOCOL）")" || ([[ -n "${TUNNEL_TOKEN:-}" ]] && echo "固定隧道，安装 cloudflared 并用 token 注册服务，路由装完手动加" || echo "固定隧道，没给 token，跳过 cloudflared 注册（自己装），路由装完手动加")))
  ${C_BOLD}订阅${C_RESET}    $([[ "$SUB_MODE" == on ]] && echo "短链本地 $SUB_PORT，路径 /$SUB_PATH 与 /$CLASH_SUB_PATH（经 Tunnel 路由）" || echo "不开启短链，只打印链接 + Clash 配置文件")
EOF
ui_line
if [[ "$DRY_RUN" == 1 ]]; then
  log "dry-run：未改动系统。正式运行去掉 --dry-run 即可。"
  exit 0
fi
if [[ "${ASSUME_YES:-0}" != 1 ]]; then
  [[ -t 0 ]] || die "非交互环境请加 ASSUME_YES=1"
  ui_ask "确认开始？"
  printf ' %s[y]%s 开始  %s[N]%s 取消（默认）: ' "$C_GREEN" "$C_RESET" "$C_YELLOW" "$C_RESET"
  read -r ans
  [[ "$ans" =~ ^[Yy]$ ]] || die "已取消"
fi

# ---------- 预检 ----------
[[ $EUID -eq 0 ]] || die "请用 root 运行：sudo bash $0"
command -v apt-get >/dev/null || die "本脚本只支持 Debian/Ubuntu（apt）"
_os_id="$(sed -n 's/^ID=//p' /etc/os-release 2>/dev/null | tr -d '"' | head -1)"
case "$_os_id" in
  debian|ubuntu) ;;
  *) warn "未识别的发行版 ID=${_os_id:-未知}，脚本按 Debian/Ubuntu 继续" ;;
esac
command -v systemctl >/dev/null || die "需要 systemd（systemctl 不存在）"
[[ -d /run/systemd/system ]] || warn "未检测到 systemd 正在运行，服务注册可能失败"
case "$(uname -m)" in
  x86_64) XRAY_ARCH="64"; CF_ARCH="amd64" ;;
  aarch64) XRAY_ARCH="arm64-v8a"; CF_ARCH="arm64" ;;
  *) die "不支持的架构: $(uname -m)" ;;
esac

EXISTING=0
[[ -x "$INSTALL_DIR/xray" ]] && EXISTING=1
if [[ "$EXISTING" == 1 ]]; then
  log "检测到已有 argo-node 安装：默认全新重装（直接覆盖，全部凭据重新生成）"
fi

TMPDIR_WORK="$(mktemp -d)"
chmod 700 "$TMPDIR_WORK"
trap 'rm -rf "$TMPDIR_WORK"' EXIT
ROLLBACK_FILES=(
  "$CONFIG_DIR/config.json" "$INSTALL_DIR/xray"
  "$INSTALL_DIR/geoip.dat" "$INSTALL_DIR/geosite.dat"
  "$INSTALL_DIR/sub-server.py" "$INSTALL_DIR/dispatch.py"
  "$CONFIG_DIR/sub.env" "$CONFIG_DIR/sub.txt" "$CONFIG_DIR/clash.yaml"
  "$CONFIG_DIR/dispatch.env" "$CONFIG_DIR/cloudflared.env"
  "$CONFIG_DIR/reused-tunnel" "$CONFIG_DIR/cloudflared-owned"
  "$SUMMARY" "$CLASH_FILE"
  /etc/systemd/system/argo-node.service /etc/systemd/system/argo-node-sub.service
  /etc/systemd/system/argo-dispatch.service /etc/systemd/system/argo-quick-tunnel.service
  /etc/systemd/system/cloudflared.service /etc/cloudflared/config.yml
  /etc/sysctl.d/99-argo-node-bbr.conf
  "$CONFIG_DIR/bbr-prev.txt" "$CONFIG_DIR/bbr-conf-orig.txt"
  /etc/apt/sources.list.d/cloudflared.list
  /etc/apt/sources.list.d/cloudflared.list.bak-argo
  /run/systemd/system/argo-node.service /run/systemd/system/argo-node-sub.service
  /run/systemd/system/argo-dispatch.service /run/systemd/system/argo-quick-tunnel.service
  /run/systemd/system/cloudflared.service
  /etc/systemd/system/multi-user.target.wants/argo-node.service
  /etc/systemd/system/multi-user.target.wants/argo-node-sub.service
  /etc/systemd/system/multi-user.target.wants/argo-dispatch.service
  /etc/systemd/system/multi-user.target.wants/argo-quick-tunnel.service
  /etc/systemd/system/multi-user.target.wants/cloudflared.service
  /run/systemd/system/multi-user.target.wants/argo-node.service
  /run/systemd/system/multi-user.target.wants/argo-node-sub.service
  /run/systemd/system/multi-user.target.wants/argo-dispatch.service
  /run/systemd/system/multi-user.target.wants/argo-quick-tunnel.service
  /run/systemd/system/multi-user.target.wants/cloudflared.service
  # 目录本身也入 manifest（排最后：文件先恢复/删除，目录属主/属组/权限最后
  # 恢复；订阅权限会改 CONFIG_DIR 组与 750，回滚须能还原安装前状态）
  "$CONFIG_DIR" "$INSTALL_DIR"
)
ROLLBACK_SERVICES=(argo-node argo-node-sub argo-dispatch argo-quick-tunnel cloudflared)
unit_is_ours() { # $1=unit 路径：只认脚本标记，Description 宽泛匹配会误认用户 unit
  [[ -f "$1" ]] && grep -q '^# ArgoX-nd managed$' "$1"
}
backup_unit_takeover() { # 安装前同名非脚本 unit 持久备份，卸载时还原；已有备份不覆盖
  local svc f
  for svc in argo-node argo-node-sub argo-dispatch argo-quick-tunnel cloudflared; do
    f="/etc/systemd/system/$svc.service"
    # masked unit 是指向 /dev/null 的符号链接（-f 为假），必须 -L 也算存在，
    # 否则覆盖会毁掉 mask 且无备份；cp -a 保留链接本身
    [[ -e "$f" || -L "$f" ]] || continue
    unit_is_ours "$f" && continue
    [[ -e "$CONFIG_DIR/unit-orig/$svc.service" || -L "$CONFIG_DIR/unit-orig/$svc.service" ]] && continue
    mkdir -p "$CONFIG_DIR/unit-orig"; chmod 700 "$CONFIG_DIR/unit-orig"
    if cp -a "$f" "$CONFIG_DIR/unit-orig/$svc.service"; then
      # 一并记录原 enabled/active 与链接目标，卸载恢复文件后恢复原服务状态
      { echo "enabled=$(systemctl is-enabled "$svc" 2>/dev/null || echo not-found)"
        echo "active=$(systemctl is-active "$svc" 2>/dev/null || echo inactive)"
        [[ -L "$f" ]] && echo "link=$(readlink "$f")"
      } >"$CONFIG_DIR/unit-orig/$svc.state" || die "记录原有 $svc 服务状态失败，拒绝覆盖用户 unit"
      log "检测到安装前原有 $svc.service（非脚本所有），已持久备份文件与服务状态，卸载时还原"
    else
      die "备份原有 $svc.service 失败，拒绝覆盖用户 unit"
    fi
  done
}
backup_rollback() {
  backup_unit_takeover
  mkdir -p "$TMPDIR_WORK/rollback"
  : >"$TMPDIR_WORK/rollback/manifest"
  local i=0 f mode ftype target owner
  for f in "${ROLLBACK_FILES[@]}"; do
    if [[ -e "$f" || -L "$f" ]]; then
      # manifest 显式记录类型：l=符号链接 f=普通文件 d=目录 o=其他，
      # 第 7 字段记录属主:属组（目录/文件恢复用；符号链接不记防跟随）。
      # 符号链接（如 masked ->/dev/null）只记链接目标、不记权限：
      # stat/chmod 会跟随链接改到目标（如 /dev/null 本身），恢复时必须跳过。
      # 目录只记元数据不 cp -a 整树（内容由各自文件条目负责；整树复制
      # 恢复时还会嵌套进同名目录）。
      if [[ -L "$f" ]]; then
        ftype=l; mode="-"; target="$(readlink "$f")"; owner="-"
        cp -a "$f" "$TMPDIR_WORK/rollback/$i"
      elif [[ -d "$f" ]]; then
        ftype=d; mode="$(stat -c '%a' "$f" 2>/dev/null || echo 755)"; target="-"
        owner="$(stat -c '%U:%G' "$f" 2>/dev/null || echo -)"
      elif [[ -f "$f" ]]; then
        ftype=f; mode="$(stat -c '%a' "$f" 2>/dev/null || echo 644)"; target="-"
        owner="$(stat -c '%U:%G' "$f" 2>/dev/null || echo -)"
        cp -a "$f" "$TMPDIR_WORK/rollback/$i"
      else
        ftype=o; mode="-"; target="-"; owner="-"
        cp -a "$f" "$TMPDIR_WORK/rollback/$i"
      fi
      printf '%s\t1\t%s\t%s\t%s\t%s\t%s\n' "$i" "$ftype" "$mode" "$target" "$f" "$owner" >>"$TMPDIR_WORK/rollback/manifest"
    else
      printf '%s\t0\t-\t-\t-\t%s\t-\n' "$i" "$f" >>"$TMPDIR_WORK/rollback/manifest"
    fi
    i=$((i+1))
  done
  : >"$TMPDIR_WORK/rollback/services"
  local svc state active frag
  for svc in "${ROLLBACK_SERVICES[@]}"; do
    state="$(systemctl is-enabled "$svc" 2>/dev/null || echo not-found)"
    active="$(systemctl is-active "$svc" 2>/dev/null || echo inactive)"
    frag="$(systemctl show -p FragmentPath --value "$svc" 2>/dev/null || true)"
    printf '%s\t%s\t%s\t%s\n' "$svc" "$state" "$active" "$frag" >>"$TMPDIR_WORK/rollback/services"
  done
  # 系统参数类：BBR 内核运行参数快照（失败时恢复运行态，不只恢复 conf 文件）
  {
    echo "tcp_congestion_control=$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || true)" # 读失败留空，回滚跳过不猜值
    echo "default_qdisc=$(sysctl -n net.core.default_qdisc 2>/dev/null || true)"
  } >"$TMPDIR_WORK/rollback/sysctl-runtime"
  # 外部系统修改记录：apt 源已进 manifest；crontab 本脚本不新增/不修改
  # 任何条目（Geodata 更新走 Xray 内置 geodata cron，非系统 crontab），
  # 快照只记录原状备查，回滚绝不整表写回——安装期间用户/其他程序对
  # crontab 的外部修改因此原样保留，不会被旧快照覆盖（等效合并保留）；
  # argo-sub 若本次新建，失败/卸载保留（防 uid 复用），不自动删除。
  {
    echo "cloudflared_apt_source=manifest-managed"
    [[ -d /etc/cloudflared ]] && echo "cloudflared_dir_preexisting=1" || echo "cloudflared_dir_preexisting=0"
    echo "root_cron=not-modified-by-script"
    echo "cron_service_enabled=$(systemctl is-enabled cron 2>/dev/null || echo not-found)"
    echo "cron_service_active=$(systemctl is-active cron 2>/dev/null || echo inactive)"
    if crontab -l >"$TMPDIR_WORK/rollback/root-crontab" 2>/dev/null; then
      echo "root_crontab_present=1"
    else
      : >"$TMPDIR_WORK/rollback/root-crontab"; echo "root_crontab_present=0"
    fi
    id argo-sub >/dev/null 2>&1 && echo "argo_sub_preexisting=1" || echo "argo_sub_preexisting=0"
    getent group argo-sub >/dev/null 2>&1 && echo "argo_sub_group_preexisting=1" || echo "argo_sub_group_preexisting=0"
    echo "argo_sub_policy=retain-if-created"
    echo "cloudflare_dns_and_ingress=recorded-before-change-if-cf-auto"
  } >"$TMPDIR_WORK/rollback/external-changes.txt"
  log "完整状态快照已备份到临时目录（失败自动回滚含删新文件/还原权限与服务启用状态，成功自动清理）"
}
rollback_path_ok() { # 回滚删除/覆盖白名单：manifest 路径被污染时拒绝，避免误删
  local f="$1"
  [[ -n "$f" && "$f" != *".."* ]] || return 1
  case "$f" in
    "$CONFIG_DIR"|"$INSTALL_DIR"|"$CONFIG_DIR"/*|"$INSTALL_DIR"/*) return 0 ;;
    /etc/systemd/system/argo-node.service|/etc/systemd/system/argo-node-sub.service) return 0 ;;
    /etc/systemd/system/argo-dispatch.service|/etc/systemd/system/argo-quick-tunnel.service) return 0 ;;
    /etc/systemd/system/cloudflared.service|/etc/cloudflared/config.yml) return 0 ;;
    /etc/sysctl.d/99-argo-node-bbr.conf|"$SUMMARY"|"$CLASH_FILE") return 0 ;;
    /etc/apt/sources.list.d/cloudflared.list|/etc/apt/sources.list.d/cloudflared.list.bak-argo) return 0 ;;
    /run/systemd/system/argo-node.service|/run/systemd/system/argo-node-sub.service) return 0 ;;
    /run/systemd/system/argo-dispatch.service|/run/systemd/system/argo-quick-tunnel.service) return 0 ;;
    /run/systemd/system/cloudflared.service) return 0 ;;
    /etc/systemd/system/multi-user.target.wants/argo-node.service|/etc/systemd/system/multi-user.target.wants/argo-node-sub.service) return 0 ;;
    /etc/systemd/system/multi-user.target.wants/argo-dispatch.service|/etc/systemd/system/multi-user.target.wants/argo-quick-tunnel.service) return 0 ;;
    /etc/systemd/system/multi-user.target.wants/cloudflared.service) return 0 ;;
    /run/systemd/system/multi-user.target.wants/argo-node.service|/run/systemd/system/multi-user.target.wants/argo-node-sub.service) return 0 ;;
    /run/systemd/system/multi-user.target.wants/argo-dispatch.service|/run/systemd/system/multi-user.target.wants/argo-quick-tunnel.service) return 0 ;;
    /run/systemd/system/multi-user.target.wants/cloudflared.service) return 0 ;;
    *) return 1 ;;
  esac
}
restore_external_cf() { # failures via global RB_FAILURES; token 只走 curl 配置 stdin
  local _dir="$TMPDIR_WORK/rollback"
  [[ -f "$_dir/external-cf-state" ]] || return 0
  if [[ -z "${CF_API_TOKEN:-}" || -z "${CF_ACCOUNT_ID:-}" ]]; then
    RB_FAILURES+=("Cloudflare 外部状态未恢复：回滚时无 API token/account")
    return 0
  fi
  local _tid _created _eid
  _tid="$(sed -n 's/^tunnel_id=//p' "$_dir/external-cf-state" | head -1)"
  _created="$(sed -n 's/^tunnel_created=//p' "$_dir/external-cf-state" | head -1)"
  _eid="$(sed -n 's/^dns_record_id=//p' "$_dir/external-cf-state" | head -1)"
  _cf_rb() { # method path [datafile]
    local _m="$1" _path="$2" _data="${3:-}"
    if [[ -n "$_data" ]]; then
      printf 'header = "Authorization: Bearer %s"\nheader = "Content-Type: application/json"\n' "$CF_API_TOKEN" \
        | curl -fsS --connect-timeout 10 --max-time 30 -K - -X "$_m" --data @"$_data" \
            "https://api.cloudflare.com/client/v4$_path" >/dev/null 2>&1
    else
      printf 'header = "Authorization: Bearer %s"\nheader = "Content-Type: application/json"\n' "$CF_API_TOKEN" \
        | curl -fsS --connect-timeout 10 --max-time 30 -K - -X "$_m" \
            "https://api.cloudflare.com/client/v4$_path" >/dev/null 2>&1
    fi
  }
  if [[ -s "$_dir/external-dns-originals.json" && -n "${CF_ZONE_ID:-}" ]]; then
    # 多条原记录：第一条 PUT 恢复，其余被删的逐条 POST 重建（不带 id）
    local _first=1 _rec _rid
    while read -r _rec; do
      [[ -n "$_rec" ]] || continue
      _rid="$(jq -r '.id // empty' <<<"$_rec")"
      jq -c 'del(.id)' <<<"$_rec" >"$_dir/external-dns-restore-one.json"
      if [[ "$_first" == 1 && -n "$_rid" ]]; then
        _cf_rb PUT "/zones/$CF_ZONE_ID/dns_records/$_rid" "$_dir/external-dns-restore-one.json" \
          || RB_FAILURES+=("Cloudflare DNS 原记录恢复失败: ${DOMAIN:-}")
        _first=0
      else
        _cf_rb POST "/zones/$CF_ZONE_ID/dns_records" "$_dir/external-dns-restore-one.json" \
          || RB_FAILURES+=("Cloudflare DNS 多余原记录重建失败: ${DOMAIN:-} ($_rid)")
      fi
    done < <(jq -c '.[]' "$_dir/external-dns-originals.json" 2>/dev/null)
  elif [[ -s "$_dir/external-dns-original.json" ]]; then
    if [[ -n "$_eid" && -n "${CF_ZONE_ID:-}" ]]; then
      _cf_rb PUT "/zones/$CF_ZONE_ID/dns_records/$_eid" "$_dir/external-dns-original.json" \
        || RB_FAILURES+=("Cloudflare DNS 原记录恢复失败: ${DOMAIN:-}")
    else
      RB_FAILURES+=("Cloudflare DNS 原记录未恢复：缺 record/zone id")
    fi
  elif [[ -f "$_dir/external-dns-created-id" ]]; then
    local _new_eid; _new_eid="$(cat "$_dir/external-dns-created-id")"
    if [[ -n "$_new_eid" && -n "${CF_ZONE_ID:-}" ]]; then
      _cf_rb DELETE "/zones/$CF_ZONE_ID/dns_records/$_new_eid" \
        || RB_FAILURES+=("Cloudflare 本次新建 DNS 记录删除失败: ${DOMAIN:-}")
    fi
  fi
  if [[ -n "$_tid" && -s "$_dir/external-ingress-original.json" ]]; then
    _cf_rb PUT "/accounts/$CF_ACCOUNT_ID/cfd_tunnel/$_tid/configurations" \
      "$_dir/external-ingress-original.json" \
      || RB_FAILURES+=("Cloudflare Tunnel ingress 原配置恢复失败")
  fi
  if [[ "$_created" == 1 && -n "$_tid" ]]; then
    _cf_rb DELETE "/accounts/$CF_ACCOUNT_ID/cfd_tunnel/$_tid" \
      || RB_FAILURES+=("Cloudflare 本次新建 Tunnel 删除失败（可能仍有连接）: $_tid")
  fi
}
restore_rollback() {
  [[ -f "$TMPDIR_WORK/rollback/manifest" ]] || return 1
  trap '' INT TERM  # 回滚中忽略信号，防二次中断把恢复做一半
  RB_FAILURES=()
  # 先停服务再恢复文件/二进制，防运行中进程写回或用旧 inode
  local _svc_stop
  for _svc_stop in argo-node argo-node-sub argo-dispatch argo-quick-tunnel cloudflared; do
    [[ "$_svc_stop" == cloudflared && "${REUSED_TUNNEL:-0}" == 1 ]] && continue
    systemctl stop "$_svc_stop" >/dev/null 2>&1 || true
  done
  local i exists ftype mode target f owner
  local -a _mf=()
  while IFS=$'\t' read -ra _mf; do
    # 新格式 7 字段：i/exists/type/mode/target/path/owner；兼容 6 字段与旧 4 字段
    if [[ "${#_mf[@]}" -ge 6 ]]; then
      i="${_mf[0]}"; exists="${_mf[1]}"; ftype="${_mf[2]}"; mode="${_mf[3]}"; target="${_mf[4]}"; f="${_mf[5]}"; owner="${_mf[6]:-}"
    elif [[ "${#_mf[@]}" == 4 ]]; then
      i="${_mf[0]}"; exists="${_mf[1]}"; mode="${_mf[2]}"; f="${_mf[3]}"; target="-"; owner="-"
      if [[ -L "$TMPDIR_WORK/rollback/$i" ]]; then
        ftype=l; mode="-"; target="$(readlink "$TMPDIR_WORK/rollback/$i" 2>/dev/null || echo -)"
      elif [[ -d "$TMPDIR_WORK/rollback/$i" ]]; then ftype=d
      elif [[ -e "$TMPDIR_WORK/rollback/$i" ]]; then ftype=f
      else ftype="-"; fi
    else
      RB_FAILURES+=("manifest 行格式异常（字段数 ${#_mf[@]}），跳过")
      continue
    fi
    if ! rollback_path_ok "$f"; then
      RB_FAILURES+=("跳过白名单外路径: ${f:-<空>}")
      continue
    fi
    if [[ "$exists" == 1 ]]; then
      # 先确认备份在，再动现文件，避免备份缺失时先删后报
      # （目录只记元数据、符号链接按目标重建，两者无备份文件）
      if [[ "$ftype" != l && "$ftype" != d && ! -e "$TMPDIR_WORK/rollback/$i" && ! -L "$TMPDIR_WORK/rollback/$i" ]]; then
        RB_FAILURES+=("备份文件缺失: $f"); continue
      fi
      if [[ "$ftype" == d ]]; then
        # 目录恢复只还原属主/属组/权限，不动内容（内容由文件条目负责）
        if [[ -L "$f" || ( -e "$f" && ! -d "$f" ) ]]; then
          rm -f "$f" || { RB_FAILURES+=("删现文件/链接失败: $f"); continue; }
        fi
        mkdir -p "$f" || { RB_FAILURES+=("建目录失败: $f"); continue; }
        if [[ -n "${owner:-}" && "$owner" != "-" && "$owner" =~ ^[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+$ ]]; then
          chown "$owner" "$f" 2>/dev/null || RB_FAILURES+=("目录属主/属组恢复失败: $f ($owner)")
        fi
        if [[ "$mode" =~ ^[0-7]+$ ]]; then
          chmod "$mode" "$f" 2>/dev/null || RB_FAILURES+=("目录权限恢复失败: $f ($mode)")
        fi
        continue
      fi
      mkdir -p "$(dirname "$f")" || { RB_FAILURES+=("建目录失败: $(dirname "$f")"); continue; }
      if [[ "$ftype" == l ]]; then
        # 符号链接按记录目标重建，绝不 chmod（会跟随改到目标，如 /dev/null）
        if [[ -z "${target:-}" || "$target" == "-" ]]; then
          target="$(readlink "$TMPDIR_WORK/rollback/$i" 2>/dev/null || true)"
        fi
        if [[ -z "${target:-}" ]]; then
          RB_FAILURES+=("符号链接目标缺失，未恢复: $f"); continue
        fi
        rm -f "$f" || { RB_FAILURES+=("删现文件/链接失败: $f"); continue; }
        ln -s "$target" "$f" || { RB_FAILURES+=("符号链接恢复失败: $f -> $target"); continue; }
        [[ "$(readlink "$f" 2>/dev/null)" == "$target" ]] \
          || RB_FAILURES+=("符号链接恢复校验失败: $f -> $target")
        continue
      fi
      if [[ -L "$f" ]]; then
        rm -f "$f" || { RB_FAILURES+=("删现文件/链接失败: $f"); continue; }
      fi
      cp -a "$TMPDIR_WORK/rollback/$i" "$f" || { RB_FAILURES+=("文件恢复失败: $f"); continue; }
      if [[ "$ftype" == f && -n "${owner:-}" && "$owner" != "-" && "$owner" =~ ^[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+$ && ! -L "$f" ]]; then
        chown "$owner" "$f" 2>/dev/null || RB_FAILURES+=("文件属主/属组恢复失败: $f ($owner)")
      fi
      # chmod 只对普通文件；符号链接与特殊文件一律跳过（目录在上方分支）
      if [[ "$ftype" == f && "$mode" =~ ^[0-7]+$ && ! -L "$f" ]]; then
        chmod "$mode" "$f" 2>/dev/null || RB_FAILURES+=("权限恢复失败: $f ($mode)")
      fi
    elif [[ -d "$f" && ! -L "$f" ]]; then
      # 安装前不存在的目录：文件条目已先删（目录排 manifest 最后），空了就删；
      # 仍有保留文件（unit-orig/WARP pending 等有意保留）则保留并明示，不算回滚失败
      rmdir "$f" 2>/dev/null || warn "回滚保留非空目录（内有保留文件）: $f"
    else
      rm -f "$f" || RB_FAILURES+=("删除本次新文件失败: $f")
    fi
  done <"$TMPDIR_WORK/rollback/manifest"
  systemctl daemon-reload >/dev/null 2>&1 || RB_FAILURES+=("systemctl daemon-reload 失败")
  if [[ -f "$TMPDIR_WORK/rollback/sysctl-runtime" ]]; then
    local _cc _qd
    _cc="$(sed -n 's/^tcp_congestion_control=//p' "$TMPDIR_WORK/rollback/sysctl-runtime" | head -1)"
    _qd="$(sed -n 's/^default_qdisc=//p' "$TMPDIR_WORK/rollback/sysctl-runtime" | head -1)"
    if [[ -n "$_cc" ]]; then
      sysctl -w "net.ipv4.tcp_congestion_control=$_cc" >/dev/null 2>&1 \
        || RB_FAILURES+=("BBR congestion 运行值恢复失败: $_cc")
    fi
    if [[ -n "$_qd" ]]; then
      sysctl -w "net.core.default_qdisc=$_qd" >/dev/null 2>&1 \
        || RB_FAILURES+=("BBR qdisc 运行值恢复失败: $_qd")
    fi
  fi
  if [[ -f "$TMPDIR_WORK/rollback/services" ]]; then
    local svc state active frag _linkdir
    _rb_systemctl() {
      local _desc="$1"; shift
      systemctl "$@" >/dev/null 2>&1 || RB_FAILURES+=("systemd 恢复失败: $_desc")
    }
    while IFS=$'\t' read -r svc state active frag; do
      case "$state" in
        enabled) _rb_systemctl "$svc enable" enable "$svc" ;;
        enabled-runtime) _rb_systemctl "$svc enable --runtime" enable --runtime "$svc" ;;
        disabled) _rb_systemctl "$svc disable" disable "$svc" ;;
        masked)
          if [[ -L "/etc/systemd/system/$svc.service" && "$(readlink "/etc/systemd/system/$svc.service")" == /dev/null ]]; then :
          else _rb_systemctl "$svc mask" mask "$svc"; fi ;;
        masked-runtime) _rb_systemctl "$svc mask --runtime" mask --runtime "$svc" ;;
        linked|linked-runtime)
          _linkdir=/etc/systemd/system; [[ "$state" == linked-runtime ]] && _linkdir=/run/systemd/system
          if [[ "$state" == linked ]]; then
            rm -f "/run/systemd/system/$svc.service" || RB_FAILURES+=("删 runtime 残留链接失败: $svc")
          else
            rm -f "/etc/systemd/system/$svc.service" || RB_FAILURES+=("删持久残留链接失败: $svc")
          fi
          if [[ -n "${frag:-}" && -f "$frag" && "$frag" != "$_linkdir/$svc.service" ]]; then
            mkdir -p "$_linkdir" || RB_FAILURES+=("建链接目录失败: $_linkdir")
            ln -sfn "$frag" "$_linkdir/$svc.service" 2>/dev/null \
              || RB_FAILURES+=("linked 链接重建失败: $svc -> $frag")
          elif [[ ! -L "$_linkdir/$svc.service" ]]; then
            RB_FAILURES+=("linked 原链接未恢复（FragmentPath 不可用）: $svc")
          fi ;;
        not-found)
          _rb_systemctl "$svc disable（原不存在）" disable "$svc"
          rm -f "/etc/systemd/system/multi-user.target.wants/$svc.service" \
                "/run/systemd/system/multi-user.target.wants/$svc.service" \
            || RB_FAILURES+=("清残留启用链接失败: $svc") ;;
        static|indirect|generated|transient|bad)
          RB_FAILURES+=("systemd 状态 $state 无完整恢复策略，已恢复 unit 文件: $svc") ;;
        *) RB_FAILURES+=("systemd 未知启用状态 $state，未恢复: $svc") ;;
      esac
      case "$active" in
        active) _rb_systemctl "$svc restart（恢复 active）" restart "$svc" ;;
        inactive) _rb_systemctl "$svc stop（恢复 inactive）" stop "$svc" ;;
        failed)
          _rb_systemctl "$svc stop（failed 近似 inactive）" stop "$svc"
          RB_FAILURES+=("systemd failed 状态无法精确还原，已停服务: $svc") ;;
        activating)
          _rb_systemctl "$svc restart（activating 近似 active）" restart "$svc"
          RB_FAILURES+=("systemd activating 状态无法精确还原，已重启: $svc") ;;
        deactivating)
          _rb_systemctl "$svc stop（deactivating 近似 inactive）" stop "$svc"
          RB_FAILURES+=("systemd deactivating 状态无法精确还原，已停服务: $svc") ;;
        *) RB_FAILURES+=("systemd 未知运行状态 $active，未恢复: $svc") ;;
      esac
    done <"$TMPDIR_WORK/rollback/services"
  fi
  restore_external_cf
  if [[ -f "$TMPDIR_WORK/rollback/external-changes.txt" ]] \
     && grep -q '^argo_sub_preexisting=0$' "$TMPDIR_WORK/rollback/external-changes.txt" \
     && id argo-sub >/dev/null 2>&1; then
    warn "argo-sub 为本次新建系统用户，按策略保留（防 uid 复用），未随回滚删除"
  fi
  if (( ${#RB_FAILURES[@]} > 0 )); then
    warn "回滚未完全成功，失败清单（${#RB_FAILURES[@]} 项）："
    local _x; for _x in "${RB_FAILURES[@]}"; do warn "  - $_x"; done
    return 1
  fi
  return 0
}
on_install_error() { # $1=退出码；回滚失败返回非零，调用方保留快照
  warn "安装异常退出（退出码 ${1:-1}${INSTALL_ERROR_LINE:+，出错行 $INSTALL_ERROR_LINE}），开始回滚"
  if restore_rollback; then
    warn "已回滚完整状态快照（文件/权限/服务/BBR 运行参数/外部记录）"
    warn "修复后直接重跑即可"
    return 0
  fi
  warn "回滚有失败项（见上方清单），快照将保留供人工二次恢复"
  return 1
}
on_install_exit() {
  local _rc=$?
  trap - EXIT INT TERM ERR
  set +e
  if [[ "${INSTALL_ROLLBACK_ARMED:-0}" == 1 && "${INSTALL_SUCCEEDED:-0}" != 1 \
        && "${INSTALL_ROLLBACK_DONE:-0}" != 1 && "$_rc" != 0 ]]; then
    INSTALL_ROLLBACK_DONE=1
    if ! on_install_error "$_rc"; then
      # 回滚失败保留快照：移到 /root 下 700 目录并打印路径，不随临时目录删除
      local _keep=""
      _keep="$(mktemp -d /root/argo-node-rollback.XXXXXX 2>/dev/null || true)"
      if [[ -n "$_keep" && -d "$TMPDIR_WORK/rollback" ]] && mv "$TMPDIR_WORK/rollback" "$_keep/" 2>/dev/null; then
        chmod 700 "$_keep" "$_keep/rollback" 2>/dev/null || true
        warn "回滚快照保留在 $_keep/rollback（权限 700），人工恢复后自行删除"
      elif [[ -d "${TMPDIR_WORK:-}" ]]; then
        chmod 700 "$TMPDIR_WORK" 2>/dev/null || true
        warn "回滚快照保留在 $TMPDIR_WORK/rollback（权限 700），人工恢复后自行删除"
        TMPDIR_WORK=""  # 下方清理跳过
      fi
    fi
  fi
  CF_API_TOKEN=""; TUNNEL_TOKEN=""
  if [[ "${TMPDIR_WORK:-}" == /tmp/tmp.* && -d "${TMPDIR_WORK:-}" ]]; then rm -rf "$TMPDIR_WORK"; fi
  exit "$_rc"
}
check_install_dirs_not_symlink || die "配置/安装目录是符号链接，已拒绝安装（人工换回真实目录后重跑）"
backup_rollback
INSTALL_ROLLBACK_ARMED=1
trap 'INSTALL_ERROR_LINE=$LINENO' ERR
trap on_install_exit EXIT
trap 'warn "收到 SIGINT，停止安装"; exit 130' INT
trap 'warn "收到 SIGTERM，停止安装"; exit 143' TERM

# SUB_MODE=off 权限回收不依赖任何后续条件（隧道/节点模式、下载、证书等
# 都无关）：快照武装后立即回收旧订阅安装留下的组读权限，不等装到末尾
# 才处理；中途失败时回滚恢复安装前状态，与旧订阅服务状态保持一致。
# 末尾的 apply_sub_perms off 保留作幂等复查。
if [[ "$SUB_MODE" == off ]]; then
  apply_sub_perms off || die "关闭订阅时权限回收失败，拒绝留组读残留"
fi

# 切换隧道模式重跑时停掉另一种模式的旧服务，避免旧域名/路由残留（快照之后，失败可恢复启用状态）
# 脚本自己的旧 unit/env 一并删（token 不留残留文件），非脚本所有的只停不停删
_remove_own_unit() { # $1=svc：只停删脚本自己的 unit，非脚本所有的不动
  local _f="/etc/systemd/system/$1.service"
  if [[ -f "$_f" ]] && ! grep -q '^# ArgoX-nd managed$' "$_f"; then
    warn "$1.service 非脚本所有，模式切换不停止/删除用户服务"
    return 0
  fi
  systemctl disable --now "$1" >/dev/null 2>&1 || true
  rm -f "$_f"
}
if [[ "$TUNNEL_MODE" == fixed ]]; then
  _remove_own_unit argo-quick-tunnel
  _remove_own_unit argo-dispatch
  rm -f "$CONFIG_DIR/dispatch.env"
  systemctl daemon-reload >/dev/null 2>&1 || true
else
  if [[ -f "$CONFIG_DIR/reused-tunnel" ]]; then
    # 上次是复用已有 Tunnel：cloudflared 是用户原有服务，切 quick 也不碰；
    # 旧固定路由仍指向本地端口，装完提示清理（见汇总/警告）
    warn "检测到复用已有 Tunnel 标记：保留原 cloudflared 服务与配置不停止/删除；旧 Tunnel 里指向本机的 Argo 路由请在面板手动清理，避免与 quick 域名并存"
  else
    _remove_own_unit cloudflared
    rm -f "$CONFIG_DIR/cloudflared.env" "$CONFIG_DIR/reused-tunnel"
  fi
  systemctl daemon-reload >/dev/null 2>&1 || true
fi

# ---------- 系统准备 ----------
log "安装依赖"
export DEBIAN_FRONTEND=noninteractive
if ! apt-get update -y; then
  if [[ -f /etc/apt/sources.list.d/cloudflared.list ]]; then
    warn "apt update 失败，临时备份禁用 cloudflared 源后重试"
    mv /etc/apt/sources.list.d/cloudflared.list /etc/apt/sources.list.d/cloudflared.list.bak-argo
    if apt-get update -y; then
      warn "禁用 cloudflared 源后更新成功，尝试恢复该源并验证"
      mv /etc/apt/sources.list.d/cloudflared.list.bak-argo /etc/apt/sources.list.d/cloudflared.list
      if apt-get update -y; then
        log "cloudflared 源恢复后更新正常（此前失败与该源无关或为临时问题），源已恢复"
      else
        mv /etc/apt/sources.list.d/cloudflared.list /etc/apt/sources.list.d/cloudflared.list.bak-argo
        warn "cloudflared 源恢复后更新仍失败，已再次禁用并保留备份 cloudflared.list.bak-argo，请修复该源后手动改回"
        apt-get update -y || die "禁用 cloudflared 源后 apt update 仍失败，请检查其他软件源"
      fi
    else
      mv /etc/apt/sources.list.d/cloudflared.list.bak-argo /etc/apt/sources.list.d/cloudflared.list
      die "apt update 失败且与 cloudflared 源无关，已恢复该源，请检查其他软件源"
    fi
  else
    die "apt update 失败，请检查软件源"
  fi
fi
# 系统包由 apt 按发行版仓库签名校验（独立于本脚本的信任根）
apt-get install -y -o Dpkg::Options::=--force-confold curl wget unzip jq python3 ca-certificates iproute2 openssl qrencode

# ---------- BBR ----------
BBR_MODE="${BBR_MODE:-on}"
case "$BBR_MODE" in on|off) ;; *) die "BBR_MODE 只能是 on/off" ;; esac
if [[ "$BBR_MODE" == on ]]; then
  if write_bbr_conf; then
    log "BBR 已开启（当前 $(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo 未知)）"
  else
    warn "BBR 未开启，继续安装节点"
  fi
else
  # 判断看备份记录不只看 conf：conf 已被外部删除但备份还在也要恢复运行参数
  if bbr_conf_is_ours || bbr_backup_exists; then
    if restore_bbr_prev; then
      log "BBR_MODE=off，已按备份恢复原始参数/用户原文件（脚本 BBR 配置已移除或原本不存在）"
    else
      warn "BBR_MODE=off，但原始参数/原文件恢复未完全成功（备份已保留，见上方）"
    fi
  else
    log "BBR_MODE=off，跳过 BBR（无脚本 BBR 配置，用户同名文件不动）"
  fi
fi

# ---------- 安装 Xray-core（官方 release） ----------
if [[ "$XRAY_VERSION" == latest ]]; then
  XRAY_VERSION="$(curl -fsSL --connect-timeout 10 --max-time 30 https://api.github.com/repos/XTLS/Xray-core/releases/latest \
    | grep -o '"tag_name"[[:space:]]*:[[:space:]]*"[^"]*"' | head -1 | cut -d'"' -f4 || true)"
  if [[ -z "$XRAY_VERSION" ]]; then
    XRAY_VERSION="$(curl -fsSI --connect-timeout 10 --max-time 30 https://github.com/XTLS/Xray-core/releases/latest \
      | grep -i '^location:' | grep -oE 'v[0-9]+\.[0-9]+\.[0-9]+' | head -1 || true)"
  fi
  [[ -n "$XRAY_VERSION" ]] || die "获取 Xray-core 最新版本失败"
fi
log "安装 Xray-core $XRAY_VERSION ($XRAY_ARCH)"
_xray_pkg="Xray-linux-$XRAY_ARCH.zip"
curl -fL --connect-timeout 15 --max-time 300 --retry 3 --retry-max-time 600 -o "$TMPDIR_WORK/xray.zip" \
  "https://github.com/XTLS/Xray-core/releases/download/$XRAY_VERSION/$_xray_pkg"
curl -fsSL --connect-timeout 15 --max-time 60 --retry 3 --retry-max-time 180 -o "$TMPDIR_WORK/xray.zip.dgst" \
  "https://github.com/XTLS/Xray-core/releases/download/$XRAY_VERSION/$_xray_pkg.dgst" \
  || die "Xray 校验文件下载失败，已停止安装"
_expected="$(grep -oiE 'SHA2-256=[[:space:]]*[a-f0-9]{64}' "$TMPDIR_WORK/xray.zip.dgst" | grep -oiE '[a-f0-9]{64}' | head -1 || true)"
[[ -n "$_expected" ]] || die "Xray 校验文件解析不到 SHA256，已停止安装"
_actual="$(sha256sum "$TMPDIR_WORK/xray.zip" | awk '{print $1}')"
[[ "$_expected" == "$_actual" ]] || die "Xray 安装包校验和不匹配，已停止"
# .dgst 与安装包同为官方 release 渠道：只证明完整性，非独立来源签名
log "Xray 安装包校验和验证通过（同渠道 .dgst，sha256=$_actual）"
mkdir -p "$TMPDIR_WORK/xray-pkg"
unzip -o -q "$TMPDIR_WORK/xray.zip" -d "$TMPDIR_WORK/xray-pkg"
[[ -x "$TMPDIR_WORK/xray-pkg/xray" ]] || die "Xray 安装包结构异常"

systemctl stop argo-node >/dev/null 2>&1 || true  # 装二进制/Geodata 前先停，防运行中覆盖
mkdir -p "$INSTALL_DIR" "$CONFIG_DIR"
unlink_if_symlink "$INSTALL_DIR/xray"
install -m 755 "$TMPDIR_WORK/xray-pkg/xray" "$INSTALL_DIR/xray"
log "下载 Geodata（Loyalsoldier geoip/geosite）"
for _dat in geoip.dat geosite.dat; do
  # .sha256sum 与 .dat 同渠道，只验完整性非独立签名；latest 别名在两次
  # 下载间翻版会假性不匹配，故整对重试一次，仍不匹配才停装
  _dat_ok=0
  for _try in 1 2; do
    curl -fL --connect-timeout 15 --max-time 180 --retry 3 --retry-max-time 400 -o "$TMPDIR_WORK/$_dat" \
      "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/$_dat" \
      || die "下载 $_dat 失败"
    [[ -s "$TMPDIR_WORK/$_dat" ]] || die "下载 $_dat 为空文件，已停止"
    curl -fsSL --connect-timeout 15 --max-time 60 --retry 3 --retry-max-time 180 -o "$TMPDIR_WORK/$_dat.sha256sum" \
      "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/$_dat.sha256sum" \
      || die "下载 $_dat 校验文件失败，已停止安装"
    _dat_expected="$(grep -oiE '^[a-f0-9]{64}' "$TMPDIR_WORK/$_dat.sha256sum" | head -1 || true)"
    [[ -n "$_dat_expected" ]] || die "$_dat 校验文件解析不到 SHA256，已停止安装"
    _dat_actual="$(sha256sum "$TMPDIR_WORK/$_dat" | awk '{print $1}')"
    if [[ "$_dat_expected" == "$_dat_actual" ]]; then _dat_ok=1; break; fi
    warn "$_dat 校验和不匹配（第 $_try 次，可能是 latest 翻版竞态）"
  done
  [[ "$_dat_ok" == 1 ]] || die "$_dat 校验和不匹配，已停止"
  log "$_dat 校验和验证通过（同渠道 .sha256sum，sha256=$_dat_actual）"
  install -m 644 "$TMPDIR_WORK/$_dat" "$INSTALL_DIR/$_dat.tmp" && mv -f "$INSTALL_DIR/$_dat.tmp" "$INSTALL_DIR/$_dat"
done

# ---------- 生成凭据 ----------
CLIENT_UUID="$("$INSTALL_DIR/xray" uuid 2>/dev/null || true)"
# 密钥/凭据解析容错：输出格式随版本变化时抓空/抓错直接停，不生成无效配置
[[ "$CLIENT_UUID" =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ ]] \
  || die "xray uuid 输出异常（${CLIENT_UUID:-空}），已停止安装"

# ---------- WARP MASQUE 注册（默认开启，可选直连；失败回退直连） ----------
EXIT_TAG="direct"
WARP_OUTBOUND_FILE=""
WARP_FAIL=""
if [[ "$WARP_MODE" == warp-masque ]]; then
if [[ -f "$CONFIG_DIR/warp-reg.json" ]] && valid_warp_reg "$CONFIG_DIR/warp-reg.json"; then
  cp -a "$CONFIG_DIR/warp-reg.json" "$TMPDIR_WORK/warp-reg.json"
  log "复用已有 WARP 设备注册（出口保持不变）"
  build_warp_outbound "$TMPDIR_WORK/warp-reg.json" >"$TMPDIR_WORK/warp-outbound.json"
  WARP_OUTBOUND_FILE="$TMPDIR_WORK/warp-outbound.json"
  EXIT_TAG="warp-masque"
elif register_warp_masque; then
  unlink_if_symlink "$CONFIG_DIR/warp-reg.json"
install -m 600 "$TMPDIR_WORK/warp-reg.json" "$CONFIG_DIR/warp-reg.json"
  build_warp_outbound "$TMPDIR_WORK/warp-reg.json" >"$TMPDIR_WORK/warp-outbound.json"
  WARP_OUTBOUND_FILE="$TMPDIR_WORK/warp-outbound.json"
  EXIT_TAG="warp-masque"
  log "warp-masque 出站已生成（endpoint $(jq -r '.settings.address' "$WARP_OUTBOUND_FILE")）"
else
  WARP_FAIL="WARP 注册失败，出口回退直连"
  warn "$WARP_FAIL"
fi
fi

# ---------- 写配置并校验 ----------
build_xray_config "$WARP_OUTBOUND_FILE" >"$TMPDIR_WORK/config.json"
if ! "$INSTALL_DIR/xray" run -test -config "$TMPDIR_WORK/config.json" \
     >"$TMPDIR_WORK/xray-test.log" 2>&1; then
  cat "$TMPDIR_WORK/xray-test.log" >&2
  die "配置被 Xray 拒绝，已停止（上方是内核报错）"
fi
log "Xray 配置校验通过"
unlink_if_symlink "$CONFIG_DIR/config.json"
install -m 600 "$TMPDIR_WORK/config.json" "$CONFIG_DIR/config.json"

atomic_cat /etc/systemd/system/argo-node.service 644 <<EOF
[Unit]
Description=Argo Node (VLESS+WS / VLESS+XHTTP via Cloudflare Tunnel)
# ArgoX-nd managed
After=network.target nss-lookup.target

[Service]
Type=simple
User=root
WorkingDirectory=$INSTALL_DIR
ExecStart=$INSTALL_DIR/xray run -config $CONFIG_DIR/config.json
Restart=on-failure
RestartSec=5
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable argo-node >/dev/null
systemctl restart argo-node
sleep 2
if ! systemctl is-active --quiet argo-node; then
  journalctl -u argo-node -n 30 --no-pager >&2 || true
  die "argo-node 启动失败，查上方日志"
fi
log "argo-node 已启动（$NODE_DESC）"

# ---------- cloudflared（Argo 隧道连接器） ----------
install_cloudflared() {
  if command -v cloudflared >/dev/null; then CF_BIN="$(command -v cloudflared)"; return 0; fi
  log "安装 cloudflared"
  curl -fL --connect-timeout 15 --max-time 300 --retry 3 --retry-max-time 600 -o "$TMPDIR_WORK/cloudflared.deb" \
    "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-$CF_ARCH.deb" \
    || die "cloudflared 下载失败"
  # release 说明里的 SHA256 与 .deb 同渠道，只验完整性非独立签名；
  # 取不到/解析不到时明示未校验并记录实际哈希，不假装已验证
  _cf_actual="$(sha256sum "$TMPDIR_WORK/cloudflared.deb" | awk '{print $1}')"
  _cf_expected="$(curl -fsSL --connect-timeout 10 --max-time 30 \
      https://api.github.com/repos/cloudflare/cloudflared/releases/latest 2>/dev/null \
    | jq -r '.body // empty' 2>/dev/null \
    | grep -oE "cloudflared-linux-$CF_ARCH\.deb: [a-f0-9]{64}" | grep -oE '[a-f0-9]{64}' | head -1 || true)"
  if [[ -n "$_cf_expected" ]]; then
    [[ "$_cf_expected" == "$_cf_actual" ]] || die "cloudflared 安装包校验和不匹配，已停止"
    log "cloudflared 校验和验证通过（同渠道 release 说明，sha256=$_cf_actual）"
  else
    warn "cloudflared 未能取得上游校验和，未做完整性校验（实际 sha256=$_cf_actual，仅记录）"
  fi
  dpkg -i "$TMPDIR_WORK/cloudflared.deb" >/dev/null 2>&1 \
    || apt-get install -y -f >/dev/null \
    || die "cloudflared 安装失败"
  CF_BIN="$(command -v cloudflared || true)"
  [[ -n "${CF_BIN:-}" && -x "$CF_BIN" ]] || die "cloudflared 装完仍找不到可执行文件（command -v 无结果）"
}
# ---------- 固定隧道全自动（CF API 建 Tunnel + 路径路由 + CNAME） ----------
# 任一步失败只警告并回退手动清单，不中断安装；token 用完即清。
if [[ "$TUNNEL_MODE" == fixed && "$CF_AUTO" == 1 ]]; then
  cf_api() { # $1=方法 $2=路径 $3=JSON 文件（可空）
    local method="$1" path="$2" data="${3:-}"
    local cfg="$TMPDIR_WORK/cf-curl.cfg"
    printf 'header = "Authorization: Bearer %s"\nheader = "Content-Type: application/json"\n' \
      "$CF_API_TOKEN" >"$cfg"; chmod 600 "$cfg"
    if [[ -n "$data" ]]; then
      curl -fsS --max-time 30 -K "$cfg" -X "$method" --data @"$data" \
        "https://api.cloudflare.com/client/v4$path"
    else
      curl -fsS --max-time 30 -K "$cfg" -X "$method" \
        "https://api.cloudflare.com/client/v4$path"
    fi
  }
  TUNNEL_ID=""; _tunnel_ok=0; _tunnel_created=0; _tunnel_existed=0
  # CF 状态意图先写：任何远端修改（建 Tunnel/ingress/DNS）之前先落盘意图，
  # 中途崩溃/回滚据此知道要恢复什么，不等改完才记录
  write_cf_state() {
    { echo "tunnel_id=${TUNNEL_ID:-}"
      echo "tunnel_created=${_tunnel_created:-0}"
      echo "tunnel_name=${TUNNEL_NAME:-}"
      echo "dns_record_id=${_eid:-}"
      echo "domain=${DOMAIN:-}"
    } >"$TMPDIR_WORK/rollback/external-cf-state" 2>/dev/null
  }
  _eid=""; write_cf_state || warn "CF 状态意图记录写入失败"
  if [[ -n "$EXISTING_TUNNEL_ID" ]]; then
    # 复用已有 Tunnel：只核对存在且为远程管理，不新建、不取 token、不重注册
    _tinfo="$(cf_api GET "/accounts/$CF_ACCOUNT_ID/cfd_tunnel/$EXISTING_TUNNEL_ID" 2>/dev/null || true)"
    TUNNEL_NAME="$(jq -r '.result.name // empty' <<<"$_tinfo" 2>/dev/null || true)"
    _tsrc="$(jq -r '.result.config_src // empty' <<<"$_tinfo" 2>/dev/null || true)"
    _tdel="$(jq -r '.result.deleted_at // empty' <<<"$_tinfo" 2>/dev/null || true)"
    if [[ -n "$TUNNEL_NAME" && -z "$_tdel" && "$_tsrc" == "cloudflare" ]]; then
      TUNNEL_ID="$EXISTING_TUNNEL_ID"; REUSED_TUNNEL=1; _tunnel_ok=1
      log "复用已有 Tunnel: $TUNNEL_NAME（$TUNNEL_ID），合并 Argo 路由，保留原有路由"
    elif [[ -n "$TUNNEL_NAME" && "$_tsrc" != "cloudflare" ]]; then
      warn "已有 Tunnel $TUNNEL_NAME 是本地管理（config_src=$_tsrc），API 改不了其 ingress；不新建不重注册，按装完清单手动把 Argo 路由加进它的配置文件"
    else
      warn "已有 Tunnel $EXISTING_TUNNEL_ID 在此账号查不到（token 权限/账号不一致？）；不新建不重注册，回退手动清单"
    fi
  else
    log "Cloudflare 全自动：Tunnel $TUNNEL_NAME + 路径路由 + CNAME"
    _tun_resp="$(cf_api GET "/accounts/$CF_ACCOUNT_ID/cfd_tunnel?name=$TUNNEL_NAME" 2>/dev/null || true)"
    if ! jq -e '.success == true and (.result | type == "array")' <<<"$_tun_resp" >/dev/null 2>&1; then
      warn "Tunnel 查询失败（非明确无结果），为免重复创建不新建，回退手动清单"
      _tun_resp=""
      TUNNEL_ID="__query_failed__"
    else
      TUNNEL_ID="$(jq -r '[.result[]? | select(.deleted_at == null)][0].id // empty' <<<"$_tun_resp")"
      [[ -n "$TUNNEL_ID" ]] && _tunnel_existed=1  # 同名已存在：ingress 必须 merge 不覆盖
    fi
    if [[ "$TUNNEL_ID" == "__query_failed__" ]]; then
      TUNNEL_ID=""
    elif [[ -z "$TUNNEL_ID" ]]; then
      write_cf_state || true  # 建 Tunnel 前先记意图
      jq -n --arg name "$TUNNEL_NAME" '{name:$name, config_src:"cloudflare"}' \
        >"$TMPDIR_WORK/tunnel.json"
      _tun_new="$(cf_api POST "/accounts/$CF_ACCOUNT_ID/cfd_tunnel" "$TMPDIR_WORK/tunnel.json" 2>/dev/null || true)"
      if jq -e '.success == true' <<<"$_tun_new" >/dev/null 2>&1; then
        TUNNEL_ID="$(jq -r '.result.id // empty' <<<"$_tun_new")"
        [[ -n "$TUNNEL_ID" ]] && { _tunnel_created=1; write_cf_state || true; }
      else
        TUNNEL_ID=""; warn "Tunnel 创建未确认成功（.success 非 true），不继续全自动"
      fi
    fi
    if [[ -z "$TUNNEL_ID" ]]; then
      warn "Tunnel 创建/查找失败（token 缺 Cloudflare Tunnel Edit 权限？），回退手动清单"
    else
      _tunnel_ok=1
      log "Tunnel 已就绪: $TUNNEL_NAME"
      if [[ -z "${TUNNEL_TOKEN:-}" ]]; then
        TUNNEL_TOKEN="$(cf_api GET "/accounts/$CF_ACCOUNT_ID/cfd_tunnel/$TUNNEL_ID/token" 2>/dev/null \
          | jq -r '.result // empty' 2>/dev/null || true)"
        [[ -n "$TUNNEL_TOKEN" ]] || warn "取 Tunnel token 失败，cloudflared 需手动注册"
      fi
    fi
  fi
  if [[ "$_tunnel_ok" == 1 ]]; then
    _routes_ok=0; _dns_ok=0
    # 外部修改前记录：原 ingress / 原 DNS / Tunnel 是否本次新建，失败回滚据此恢复
    _orig_cfg="$(cf_api GET "/accounts/$CF_ACCOUNT_ID/cfd_tunnel/$TUNNEL_ID/configurations" 2>/dev/null || true)"
    if [[ -n "$_orig_cfg" ]]; then
      jq -c '{config:{ingress:(.result.config.ingress // [])}}' <<<"$_orig_cfg" \
        >"$TMPDIR_WORK/rollback/external-ingress-original.json" 2>/dev/null || true
    fi
    write_cf_state || true  # ingress 修改前更新意图
    if [[ "$REUSED_TUNNEL" == 1 || "$_tunnel_existed" == 1 ]]; then
      # 复用/同名已存在 Tunnel：一律 merge 保留原路由，绝不整表覆盖
      _cur="$(jq -c '.result.config.ingress // []' <<<"$_orig_cfg" 2>/dev/null || true)"
      if [[ -n "$_cur" ]] && jq -e 'type == "array"' <<<"$_cur" >/dev/null 2>&1; then
        # 同域名残留路由提示：merge 只清同 path/同本地端口的旧 Argo 路由，
        # 其余同域名路由保留，列出来让用户确认是否手动清理
        _residual="$(jq -r --arg h "$DOMAIN" '[.[] | select(.hostname == $h) | (.path // "(无path)") + " -> " + (.service // "")] | join("; ")' <<<"$_cur" 2>/dev/null || true)"
        [[ -n "$_residual" ]] && warn "已有 Tunnel 同域名现有路由（merge 保留非本脚本的）：$_residual"
        printf '%s' "$_cur" | merge_ingress_json >"$TMPDIR_WORK/ingress.json"
      else
        warn "读已有 Tunnel ingress 失败，为免覆盖原路由不写入，手动加 Argo 路由"
        : >"$TMPDIR_WORK/ingress.json"
      fi
    else
      build_ingress_json >"$TMPDIR_WORK/ingress.json"
    fi
    if [[ -s "$TMPDIR_WORK/ingress.json" ]] && cf_api PUT "/accounts/$CF_ACCOUNT_ID/cfd_tunnel/$TUNNEL_ID/configurations" \
         "$TMPDIR_WORK/ingress.json" 2>/dev/null | jq -e '.success' >/dev/null 2>&1; then
      _routes_ok=1
      log "Tunnel 路由已写（$DOMAIN 靠路径分流到本地端口$([[ "$REUSED_TUNNEL" == 1 ]] && echo '，原有路由保留'))"
    else
      warn "Tunnel 路由写入失败，稍后在面板手动加公共主机名"
    fi
    _dns_resp="$(cf_api GET "/zones/$CF_ZONE_ID/dns_records?name=$DOMAIN" 2>/dev/null || true)"
    _eid=""; _dns_query_ok=0
    if jq -e '.success == true and (.result | type == "array")' <<<"$_dns_resp" >/dev/null 2>&1; then
      _dns_query_ok=1
      _eid="$(jq -r '.result[0].id // empty' <<<"$_dns_resp")"
    else
      warn "DNS 记录查询失败（非明确无记录），停止 DNS 修改，避免重复创建同名记录"
    fi
    _dns_count=0
    if [[ "$_dns_query_ok" == 1 ]]; then
      _dns_count="$(jq -r '.result | length' <<<"$_dns_resp")"
      if [[ "$_dns_count" -gt 1 ]]; then
        warn "检测到 $DOMAIN 有 $_dns_count 条 DNS 记录：将保留第一条改为 Tunnel CNAME 并删除其余（原记录全部快照，失败回滚恢复）"
      fi
    fi
    if [[ "$_dns_query_ok" == 1 ]]; then
      # 只处理 A/AAAA/CNAME：同名有 MX/TXT 等其他类型记录时停 DNS 修改，
      # 不删不改，避免误删邮箱/验证记录
      _bad_types="$(jq -r '[.result[] | select(.type != "A" and .type != "AAAA" and .type != "CNAME") | .type] | unique | join(",")' <<<"$_dns_resp")"
      if [[ -n "$_bad_types" ]]; then
        warn "$DOMAIN 存在非 A/AAAA/CNAME 记录（$_bad_types），停止 DNS 自动修改，请面板手动把 $DOMAIN 指向 Tunnel；其余安装继续"
        _dns_query_ok=0
      fi
    fi
    if [[ "$_dns_query_ok" == 1 && -n "$_eid" ]]; then
      jq -c '.result[0] | {type,name,content,ttl,proxied}' <<<"$_dns_resp" \
        >"$TMPDIR_WORK/rollback/external-dns-original.json" \
        || { warn "DNS 原记录保存失败，停止 DNS 修改"; _dns_query_ok=0; }
      # 多条记录：全部原记录（含 id）快照，删除多余条后回滚可逐条恢复
      jq -c '[.result[] | {id,type,name,content,ttl,proxied}]' <<<"$_dns_resp" \
        >"$TMPDIR_WORK/rollback/external-dns-originals.json" \
        || { warn "DNS 多条原记录保存失败，停止 DNS 修改"; _dns_query_ok=0; }
    fi
    write_cf_state || { warn "外部状态记录写入失败，停止 DNS 修改"; _dns_query_ok=0; }
    jq -n --arg name "$DOMAIN" --arg target "$TUNNEL_ID.cfargotunnel.com" \
      '{type:"CNAME",name:$name,content:$target,ttl:1,proxied:true}' \
      >"$TMPDIR_WORK/cname.json"
    if [[ "$_dns_query_ok" != 1 ]]; then
      _dns_ok=0
    elif [[ -n "$_eid" ]]; then
      # PUT 失败停止安装（触发回滚恢复原记录），不带病继续
      cf_api PUT "/zones/$CF_ZONE_ID/dns_records/$_eid" "$TMPDIR_WORK/cname.json" \
        2>/dev/null | jq -e '.success == true' >/dev/null 2>&1 \
        || die "DNS CNAME 更新失败，已停止安装并回滚（原记录已快照）"
      # 删除多余同名记录，避免轮询到旧目标；删失败停安装回滚恢复全部原记录
      if [[ "${_dns_count:-0}" -gt 1 ]]; then
        while read -r _extra_id; do
          [[ -n "$_extra_id" && "$_extra_id" != "$_eid" ]] || continue
          cf_api DELETE "/zones/$CF_ZONE_ID/dns_records/$_extra_id" \
            2>/dev/null | jq -e '.success == true' >/dev/null 2>&1 \
            || die "DNS 多余记录删除失败（$_extra_id），已停止安装并回滚恢复全部原记录"
        done < <(jq -r '.result[].id' <<<"$_dns_resp")
        log "已清理 $DOMAIN 的多余 DNS 记录（共 $_dns_count 条，只留 Tunnel CNAME）"
      fi
      _dns_ok=1
    else
      _dns_new="$(cf_api POST "/zones/$CF_ZONE_ID/dns_records" "$TMPDIR_WORK/cname.json" 2>/dev/null || true)"
      if jq -e '.success == true' <<<"$_dns_new" >/dev/null 2>&1; then
        _new_id="$(jq -r '.result.id // empty' <<<"$_dns_new")"
      else
        # POST 失败/超时可能服务端已创建：重查确认，不假定不存在
        warn "DNS CNAME 创建未确认成功，重新查询确认远端状态"
        _dns_re="$(cf_api GET "/zones/$CF_ZONE_ID/dns_records?name=$DOMAIN" 2>/dev/null || true)"
        jq -e '.success == true and (.result | type == "array")' <<<"$_dns_re" >/dev/null 2>&1 \
          || die "DNS 创建失败且重查也失败，远端状态不确定，已停止安装；请面板核对 $DOMAIN 是否已建记录"
        _new_id="$(jq -r --arg t "$TUNNEL_ID.cfargotunnel.com" '[.result[]? | select(.content == $t)][0].id // empty' <<<"$_dns_re")"
        [[ -n "$_new_id" ]] || die "DNS CNAME 创建失败（重查确认未创建），已停止安装并回滚"
        log "重查确认 DNS 记录实际已创建（POST 响应丢失），继续并记录 ID 供回滚"
      fi
      if [[ -n "$_new_id" ]] && printf '%s\n' "$_new_id" >"$TMPDIR_WORK/rollback/external-dns-created-id"; then
        _dns_ok=1
      else
        die "DNS 记录已创建但 ID 保存失败，已停止安装；请面板核对 $DOMAIN"
      fi
    fi
    if [[ "$_dns_ok" == 1 ]]; then
      # 完成复查：记录确实指向预期 Tunnel
      _dns_verify="$(cf_api GET "/zones/$CF_ZONE_ID/dns_records?name=$DOMAIN" 2>/dev/null || true)"
      jq -e --arg t "$TUNNEL_ID.cfargotunnel.com" \
        '.success == true and (.result | length == 1) and (.result[0].content == $t)' \
        <<<"$_dns_verify" >/dev/null 2>&1 \
        || die "DNS 复查未确认 $DOMAIN 指向 $TUNNEL_ID.cfargotunnel.com，已停止安装并回滚"
    fi
    if [[ "$_dns_ok" == 1 ]]; then
      log "CNAME 已写：$DOMAIN -> $TUNNEL_ID.cfargotunnel.com（橙云）"
    else
      warn "CNAME 写入失败，稍后在面板手动加 DNS 记录"
    fi
    if [[ "$_routes_ok" == 1 && "$_dns_ok" == 1 ]]; then
      CF_AUTO_OK=1
    else
      warn "全自动未完全成功，按装完打印的清单手动补齐"
    fi
  fi
  # CF_API_TOKEN 保留在内存至 EXIT：后续 die 回滚恢复 DNS/ingress 需要，EXIT 时清除
fi
if [[ "$TUNNEL_MODE" == quick ]]; then
  _routes=""
  [[ "$NEED_WS" == 1 ]] && _routes="$_routes$WS_PATH=$WS_PORT,"
  [[ "$NEED_XHTTP" == 1 ]] && _routes="$_routes$XHTTP_PATH=$XHTTP_PORT,"
  [[ "$SUB_MODE" == on ]] && _routes="$_routes$SUB_PATH=$SUB_PORT,$CLASH_SUB_PATH=$SUB_PORT,"
  unlink_if_symlink "$INSTALL_DIR/dispatch.py"; unlink_if_symlink "$CONFIG_DIR/dispatch.env"
  build_dispatch_py >"$INSTALL_DIR/dispatch.py"
  chmod 755 "$INSTALL_DIR/dispatch.py"
  atomic_cat "$CONFIG_DIR/dispatch.env" 600 <<DISPATCH_ENV_EOF
DISPATCH_PORT=$DISPATCH_PORT
DISPATCH_ROUTES=${_routes%,}
DISPATCH_ENV_EOF
  atomic_cat /etc/systemd/system/argo-dispatch.service 644 <<DISPATCH_SVC_EOF
[Unit]
Description=Argo Node Path Dispatcher (quick tunnel)
# ArgoX-nd managed
After=network.target

[Service]
Type=simple
User=root
EnvironmentFile=$CONFIG_DIR/dispatch.env
ExecStart=/usr/bin/python3 $INSTALL_DIR/dispatch.py
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
DISPATCH_SVC_EOF
  systemctl daemon-reload
  systemctl enable argo-dispatch >/dev/null
  systemctl restart argo-dispatch
  sleep 1
  systemctl is-active --quiet argo-dispatch \
    || { journalctl -u argo-dispatch -n 20 --no-pager >&2 || true; die "分流代理启动失败"; }
  log "路径分流代理已启动（127.0.0.1:$DISPATCH_PORT）"
  install_cloudflared
  atomic_cat /etc/systemd/system/argo-quick-tunnel.service 644 <<QUICK_SVC_EOF
[Unit]
Description=Argo Quick Tunnel (trycloudflare)
# ArgoX-nd managed
After=network.target argo-dispatch.service

[Service]
Type=simple
User=root
ExecStart=${CF_BIN:-/usr/bin/cloudflared} tunnel --no-autoupdate --protocol $CF_PROTOCOL --url http://localhost:$DISPATCH_PORT
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
QUICK_SVC_EOF
  systemctl daemon-reload
  systemctl enable argo-quick-tunnel >/dev/null
  _quick_since="$(date '+%Y-%m-%d %H:%M:%S')"
  systemctl restart argo-quick-tunnel
  log "临时隧道启动中，等 trycloudflare 域名（最多 60 秒）"
  DOMAIN=""
  for _i in $(seq 1 30); do
    sleep 2
    DOMAIN="$(journalctl -u argo-quick-tunnel --since "$_quick_since" --no-pager 2>/dev/null \
      | grep -oE '[a-z0-9-]+\.trycloudflare\.com' | tail -1 || true)"
    [[ -n "$DOMAIN" ]] && break
  done
  if [[ -z "$DOMAIN" ]]; then
    journalctl -u argo-quick-tunnel -n 30 --no-pager >&2 || true
    die "临时隧道域名获取失败，查上方日志后重跑"
  fi
  log "临时域名: $DOMAIN（服务重启后会变，链接需重新生成）"
elif [[ "$REUSED_TUNNEL" == 1 || -n "$EXISTING_TUNNEL_ID" ]]; then
  # 写标记：卸载时凭此保留原有 cloudflared 服务与 /etc/cloudflared
  mkdir -p "$CONFIG_DIR"
  printf '%s\n' "${EXISTING_TUNNEL_ID:-reused}" >"$CONFIG_DIR/reused-tunnel"
  log "复用本机已有 cloudflared 服务，未重注册（原 Tunnel 不受影响）"
elif [[ -n "${TUNNEL_TOKEN:-}" ]]; then
  rm -f "$CONFIG_DIR/reused-tunnel"
  install_cloudflared
  log "注册 cloudflared 服务（token 不打印）"
  # 不用 cloudflared service install：带 --protocol 时可能退出 0 却没生成 unit，
  # 随后 restart 报 Unit not found。自写 unit，token 放 600 环境文件。
  cloudflared service uninstall >/dev/null 2>&1 || true
  mkdir -p "$CONFIG_DIR"
  # 记录 /etc/cloudflared 所有权：安装前不存在=脚本创建（卸载可整删），
  # 已存在=用户原有（卸载保留）。判断依据快照时记录。
  if grep -q '^cloudflared_dir_preexisting=1$' "$TMPDIR_WORK/rollback/external-changes.txt" 2>/dev/null; then
    printf 'owned=0\n' >"$CONFIG_DIR/cloudflared-owned"
  else
    printf 'owned=1\n' >"$CONFIG_DIR/cloudflared-owned"
  fi
  chmod 600 "$CONFIG_DIR/cloudflared-owned"
  unlink_if_symlink "$CONFIG_DIR/cloudflared.env"
  ( umask 077; printf 'TUNNEL_TOKEN=%s\n' "$TUNNEL_TOKEN" >"$CONFIG_DIR/cloudflared.env" )
  chmod 600 "$CONFIG_DIR/cloudflared.env"
  atomic_cat /etc/systemd/system/cloudflared.service 644 <<CF_SVC_EOF
[Unit]
Description=Cloudflare Tunnel (ArgoX-nd)
# ArgoX-nd managed
After=network.target

[Service]
Type=simple
User=root
EnvironmentFile=$CONFIG_DIR/cloudflared.env
ExecStart=${CF_BIN:-/usr/bin/cloudflared} tunnel --no-autoupdate --protocol $CF_PROTOCOL run
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
CF_SVC_EOF
  systemctl daemon-reload
  systemctl enable cloudflared >/dev/null 2>&1 || true
  _cf_since="$(date '+%Y-%m-%d %H:%M:%S')"
  systemctl restart cloudflared \
    || { journalctl -u cloudflared -n 20 --no-pager >&2 || true; \
         warn "cloudflared 启动失败，查上方日志；节点本地服务不受影响"; }
  _cf_ok=0
  for _i in $(seq 1 10); do
    sleep 2
    if journalctl -u cloudflared --since "$_cf_since" --no-pager 2>/dev/null \
         | grep -qi "Registered tunnel connection"; then _cf_ok=1; break; fi
    systemctl is-active --quiet cloudflared || break
  done
  if [[ "$_cf_ok" == 1 ]]; then
    log "cloudflared 已启动并连上 Cloudflare"
  else
    journalctl -u cloudflared -n 20 --no-pager >&2 || true
    warn "cloudflared 未确认连上（token/网络/协议问题），查上方日志；节点本地服务不受影响"
  fi
  TUNNEL_TOKEN=""
else
  if [[ "$CF_AUTO_OK" == 1 ]]; then
    warn "路由与 CNAME 已自动写入，但没拿到 Tunnel token，cloudflared 需自己注册（面板 Tunnel -> Install connector）"
  elif [[ -n "$EXISTING_TUNNEL_ID" ]]; then
    warn "本机已有 Tunnel 未自动合并成功，按下面清单把 Argo 路由手动加进已有 Tunnel（不要新建/重注册）"
  else
    warn "没给 Tunnel token，跳过 cloudflared 安装注册；自己装好后按下面路由填"
  fi
fi

# ---------- 汇总与订阅打印 ----------
WS_LINK=""; XHTTP_LINK=""; LINKS_BLOCK=""
for _pref in "$PREFERRED_HOST" "$PREFERRED_HOST2"; do
  [[ "$_pref" == "$PREFERRED_HOST2" && "$PREFERRED_HOST2" == "$PREFERRED_HOST" ]] && continue
  _sfx=""; [[ "$_pref" == "$PREFERRED_HOST2" ]] && _sfx="-优选2"
  if [[ "$NEED_WS" == 1 ]]; then
    WS_LINK="$(build_ws_link "$_pref" "$_sfx")"
    [[ -z "$_sfx" ]] && WS_LINK_QR="$WS_LINK"
    [[ -n "$LINKS_BLOCK" ]] && LINKS_BLOCK="$LINKS_BLOCK
"
    LINKS_BLOCK="${LINKS_BLOCK}$WS_LINK"
  fi
  if [[ "$NEED_XHTTP" == 1 ]]; then
    XHTTP_LINK="$(build_xhttp_link "$_pref" "$_sfx")"
    [[ -z "$_sfx" ]] && XHTTP_LINK_QR="$XHTTP_LINK"
    [[ -n "$LINKS_BLOCK" ]] && LINKS_BLOCK="$LINKS_BLOCK
"
    LINKS_BLOCK="${LINKS_BLOCK}$XHTTP_LINK"
  fi
done
unlink_if_symlink "$CLASH_FILE"
build_clash_yaml >"$CLASH_FILE"
chmod 600 "$CLASH_FILE"

# ---------- 订阅短链服务（本地监听，经 Tunnel 路由暴露） ----------
SUB_V2RAYN_URL=""; SUB_CLASH_URL=""; SUB_SUMMARY=""
if [[ "$SUB_MODE" == on ]]; then
  ensure_sub_user
  # 旧订阅文件若是符号链接，先删链接本身再写，绝不写穿到链接目标
  for _sub_f in "$CONFIG_DIR/sub.txt" "$CONFIG_DIR/clash.yaml" "$CONFIG_DIR/sub.env"; do
    [[ -L "$_sub_f" ]] && rm -f "$_sub_f"
  done
  printf '%s' "$LINKS_BLOCK" | base64 -w0 >"$CONFIG_DIR/sub.txt"
  cp "$CLASH_FILE" "$CONFIG_DIR/clash.yaml"
  unlink_if_symlink "$INSTALL_DIR/sub-server.py"
  build_sub_server_py >"$INSTALL_DIR/sub-server.py"
  chmod 755 "$INSTALL_DIR/sub-server.py"
  atomic_cat "$CONFIG_DIR/sub.env" 600 <<EOF
SUB_PORT=$SUB_PORT
SUB_PATH=$SUB_PATH
CLASH_SUB_PATH=$CLASH_SUB_PATH
SUB_FILE=$CONFIG_DIR/sub.txt
CLASH_SERVE_FILE=$CONFIG_DIR/clash.yaml
EOF
  apply_sub_perms on || die "订阅文件/目录权限设置失败（argo-sub 组读 750/640）"
  atomic_cat /etc/systemd/system/argo-node-sub.service 644 <<EOF
[Unit]
Description=Argo Node Subscription Short Links
# ArgoX-nd managed
After=network.target

[Service]
Type=simple
User=argo-sub
Group=argo-sub
EnvironmentFile=$CONFIG_DIR/sub.env
ExecStart=/usr/bin/python3 $INSTALL_DIR/sub-server.py
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadOnlyPaths=$CONFIG_DIR $INSTALL_DIR
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable argo-node-sub >/dev/null
  systemctl restart argo-node-sub
  sleep 1
  if ! systemctl is-active --quiet argo-node-sub; then
    journalctl -u argo-node-sub -n 30 --no-pager >&2 || true
    die "订阅短链服务启动失败，查上方日志"
  fi
  curl -fsS --max-time 5 "http://127.0.0.1:$SUB_PORT/$SUB_PATH" >/dev/null \
    || die "订阅短链本机自测失败（v2rayN 路径）"
  curl -fsS --max-time 5 "http://127.0.0.1:$SUB_PORT/$CLASH_SUB_PATH" >/dev/null \
    || die "订阅短链本机自测失败（Clash 路径）"
  SUB_V2RAYN_URL="https://$DOMAIN/$SUB_PATH"
  SUB_CLASH_URL="https://$DOMAIN/$CLASH_SUB_PATH"
  SUB_SUMMARY="v2rayN 短链: $SUB_V2RAYN_URL
Clash 短链:  $SUB_CLASH_URL
"
  log "订阅短链已开启并自测通过（本地 $SUB_PORT，经 Tunnel 暴露）"
else
  # 只停删脚本自己的 sub unit；同名用户 unit（已备份待卸载还原）不动
  if [[ ! -f /etc/systemd/system/argo-node-sub.service ]] || grep -q '^# ArgoX-nd managed$' /etc/systemd/system/argo-node-sub.service; then
    systemctl disable --now argo-node-sub >/dev/null 2>&1 || true
    rm -f /etc/systemd/system/argo-node-sub.service
    systemctl daemon-reload >/dev/null 2>&1 || true
  else
    warn "argo-node-sub.service 非脚本所有（SUB_MODE=off），不停止/禁用用户服务"
  fi
  # 完整回收权限再删文件：订阅文件 root:root 600、配置目录 root:root 700，
  # 不留 argo-sub 组读残留（删文件失败时凭据也不对该组可读）
  apply_sub_perms off || die "关闭订阅时权限回收失败，拒绝留组读残留"
  rm -f "$CONFIG_DIR/sub.txt" "$CONFIG_DIR/clash.yaml" "$CONFIG_DIR/sub.env"
fi

# 装完自检：本地端口监听
SELF_CHECK=""
if [[ "$NEED_WS" == 1 ]]; then
  ss -tln 2>/dev/null | grep -q "127.0.0.1:$WS_PORT " \
    && SELF_CHECK="WS 本地 $WS_PORT 监听正常" \
    || SELF_CHECK="WS 本地 $WS_PORT 未监听，查 journalctl -u argo-node"
fi
if [[ "$NEED_XHTTP" == 1 ]]; then
  ss -tln 2>/dev/null | grep -q "127.0.0.1:$XHTTP_PORT " \
    && SELF_CHECK="$SELF_CHECK；XHTTP 本地 $XHTTP_PORT 监听正常" \
    || SELF_CHECK="$SELF_CHECK；XHTTP 本地 $XHTTP_PORT 未监听"
fi
log "自检：$SELF_CHECK"
case "$SELF_CHECK" in *未监听*) warn "装完自检有端口未监听，查 journalctl -u argo-node" ;; esac
if [[ "$SUB_MODE" == on ]]; then
  _sub_code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "http://127.0.0.1:$SUB_PORT/$SUB_PATH" || true)"
  [[ "$_sub_code" == 200 ]] || warn "订阅本机验证非 200（$_sub_code），查 journalctl -u argo-node-sub"
fi

# Tunnel 路由清单（面板公共主机名，靠路径分流到不同本地端口）
ROUTES_BLOCK=""
[[ "$NEED_WS" == 1 ]] && ROUTES_BLOCK="${ROUTES_BLOCK}  $DOMAIN  路径 /$WS_PATH  ->  http://localhost:$WS_PORT
"
[[ "$NEED_XHTTP" == 1 ]] && ROUTES_BLOCK="${ROUTES_BLOCK}  $DOMAIN  路径 /$XHTTP_PATH  ->  http://localhost:$XHTTP_PORT
"
if [[ "$SUB_MODE" == on ]]; then
  ROUTES_BLOCK="${ROUTES_BLOCK}  $DOMAIN  路径 /$SUB_PATH  ->  http://localhost:$SUB_PORT
  $DOMAIN  路径 /$CLASH_SUB_PATH  ->  http://localhost:$SUB_PORT
"
fi
unlink_if_symlink "$SUMMARY"
atomic_cat "$SUMMARY" 600 <<EOF
Argo 节点汇总（$(date '+%F %T')，脚本 v$SCRIPT_VERSION，无面板）
Xray 版本:  $XRAY_VERSION
节点域名:   $DOMAIN:443（经 Cloudflare Tunnel，本地只监听 127.0.0.1）
节点模式:   $NODE_MODE（$NODE_DESC）
客户端 UUID: $CLIENT_UUID
出口:       $EXIT_TAG${WARP_FAIL:+（$WARP_FAIL）}
路由:       $ROUTING_MODE（完整 9 条，Geodata 每天 04:00 从 Loyalsoldier 自动更新）
配置文件:   $CONFIG_DIR/config.json
Clash 配置: $CLASH_FILE
${SUB_SUMMARY}自检:       $SELF_CHECK
服务:       systemctl status argo-node $([[ "$TUNNEL_MODE" == quick ]] && echo "argo-dispatch argo-quick-tunnel" || echo cloudflared)

$(if [[ "$TUNNEL_MODE" == quick ]]; then
  echo "临时隧道：quick tunnel -> 分流端口 $DISPATCH_PORT，路径分流自动完成，不用在面板加路由。"
  echo "注意：argo-quick-tunnel 服务重启后域名会变，本汇总与链接随即作废，重跑脚本重新生成。"
else
  if [[ "$CF_AUTO_OK" == 1 ]]; then
    echo "$([[ "$REUSED_TUNNEL" == 1 ]] && echo "已复用本机已有 Tunnel（${TUNNEL_NAME:-}）：Argo 路由已合并进其 ingress（原有路由保留），CNAME 已写入，无需面板操作。Argo 路由清单：" || echo "Cloudflare Tunnel 已全自动建好（${TUNNEL_NAME:-}）：路径路由与 CNAME 已写入，无需面板操作。路由清单：")"
  else
    echo "Cloudflare 面板 Tunnel 公共主机名路由（逐条添加）："
  fi
  printf '%s' "$ROUTES_BLOCK"
fi)
v2rayN 订阅:
$LINKS_BLOCK
EOF
chmod 600 "$SUMMARY"

if [[ "$TUNNEL_MODE" == quick ]]; then
  ui_title "完成：临时隧道已通（重启域名会变）"
elif [[ "$CF_AUTO_OK" == 1 ]]; then
  ui_title "$([[ "$REUSED_TUNNEL" == 1 ]] && echo "完成：已复用已有 Tunnel，Argo 路由已合并" || echo "完成：Tunnel 已全自动建好")"
else
  ui_title "完成：先在 Cloudflare 面板加 Tunnel 路由"
fi
cat <<EOF
$(if [[ "$TUNNEL_MODE" == quick ]]; then
  echo "  ${C_BOLD}临时域名${C_RESET}: $DOMAIN（quick tunnel -> 分流端口 $DISPATCH_PORT，服务重启后域名会变，链接作废重跑脚本）"
elif [[ "$CF_AUTO_OK" == 1 ]]; then
  echo "  ${C_BOLD}Tunnel${C_RESET} ${TUNNEL_NAME:-} $([[ "$REUSED_TUNNEL" == 1 ]] && echo "（复用已有，原路由保留）Argo 路由已合并，CNAME 已写入：" || echo "已全自动建好，路径路由与 CNAME 已写入：")"
  printf '%s' "$ROUTES_BLOCK"
else
  echo "  ${C_BOLD}公共主机名路由${C_RESET}（Zero Trust -> Networks -> Tunnels -> 你的 Tunnel -> Public Hostname，逐条添加）："
  printf '%s' "$ROUTES_BLOCK"
fi)
$([[ "$SUB_MODE" == on ]] && printf '  %sv2rayN 短链%s: %s\n  %sClash 短链%s:  %s\n' "$C_BOLD" "$C_RESET" "$SUB_V2RAYN_URL" "$C_BOLD" "$C_RESET" "$SUB_CLASH_URL" || printf '  %sv2rayN%s（复制导入）:\n%s\n' "$C_BOLD" "$C_RESET" "$(printf '%s\n' "$LINKS_BLOCK" | sed 's/^/  /')")
  ${C_BOLD}Clash/Mihomo${C_RESET}: 完整配置已写 $CLASH_FILE（含节点与分流规则）
  ${C_BOLD}汇总${C_RESET}: $SUMMARY
  ${C_BOLD}出口${C_RESET}: $EXIT_TAG${WARP_FAIL:+（$WARP_FAIL）}
EOF
if [[ -t 1 ]] && command -v qrencode >/dev/null; then
  if [[ "$SUB_MODE" == on ]]; then
    printf '  %sv2rayN 短链二维码%s\n' "$C_BOLD" "$C_RESET"
    qrencode -t ANSIUTF8 "$SUB_V2RAYN_URL"
    printf '  %sClash 短链二维码%s\n' "$C_BOLD" "$C_RESET"
    qrencode -t ANSIUTF8 "$SUB_CLASH_URL"
  else
    [[ "$NEED_WS" == 1 ]] && { printf '  %sWS 节点二维码%s\n' "$C_BOLD" "$C_RESET"; qrencode -t ANSIUTF8 "${WS_LINK_QR:-$WS_LINK}"; }
    [[ "$NEED_XHTTP" == 1 ]] && { printf '  %sXHTTP 节点二维码%s\n' "$C_BOLD" "$C_RESET"; qrencode -t ANSIUTF8 "${XHTTP_LINK_QR:-$XHTTP_LINK}"; }
  fi
fi
ui_line
warn "节点本地端口不用放行安全组；域名不要加 Access（客户端过不了登录），靠随机路径 + UUID 保护"

INSTALL_SUCCEEDED=1
cleanup_residuals
