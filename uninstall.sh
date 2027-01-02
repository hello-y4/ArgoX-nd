#!/usr/bin/env bash
# ArgoX-nd 卸载（独立版，与主脚本菜单卸载同逻辑）：删服务与配置，面板 Tunnel 自己删。
# 只删带脚本标记的 unit；安装前原有同名 unit 有备份则还原文件（状态不精确还原，
# 完整还原用主脚本菜单 [4]）。复用已有 Tunnel 时保留 cloudflared 不动。
set -u
[[ $EUID -eq 0 ]] || { echo "请用 root 运行：sudo bash $0" >&2; exit 1; }
reused=0; owned=0
[[ -f /etc/argo-node/reused-tunnel ]] && reused=1
grep -q '^owned=1$' /etc/argo-node/cloudflared-owned 2>/dev/null && owned=1
del="服务 argo-node / argo-node-sub / argo-dispatch / argo-quick-tunnel、/usr/local/argo-node、/etc/argo-node、汇总与 Clash 配置、BBR 配置"
echo "将删除：$del"
[[ "$reused" == 1 ]] && echo "检测到复用已有 Tunnel：保留 cloudflared 服务与 /etc/cloudflared 不动"
[[ "$reused" == 0 && "$owned" == 0 && -d /etc/cloudflared ]] && echo "保留 /etc/cloudflared（无脚本所有权记录，确认无用后手动删）"
echo "Cloudflare 面板里的 Tunnel 与路由要自己删"
read -r -p "输入 yes 确认删除: " ans || true
[[ "$ans" == yes ]] || { echo "已取消"; exit 0; }
for d in /etc/argo-node /usr/local/argo-node; do
  [[ -L "$d" ]] && { echo "目录是符号链接，拒绝卸载（人工换回真实目录后重跑）: $d" >&2; exit 1; }
done
keep=0
remove_unit() { # $1=svc：有原备份则还原，只删带标记的脚本 unit，非脚本所有的保留
  local f="/etc/systemd/system/$1.service" bak="/etc/argo-node/unit-orig/$1.service"
  if [[ -e "$bak" || -L "$bak" ]]; then
    systemctl disable --now "$1" >/dev/null 2>&1 || true
    rm -f "$f" && cp -a "$bak" "$f" && echo "已还原安装前原有 $1.service（服务状态请手动确认）" \
      || { echo "警告：还原原有 $1.service 失败，备份保留在 $bak" >&2; keep=1; }
  elif [[ -f "$f" && ! -L "$f" ]] && grep -q '^# ArgoX-nd managed$' "$f"; then
    systemctl disable --now "$1" >/dev/null 2>&1 || true
    rm -f "$f"
  elif [[ -e "$f" || -L "$f" ]]; then
    echo "保留非脚本所有的 $1.service（无标记且无接管备份）"
  fi
}
for svc in argo-node argo-node-sub argo-dispatch argo-quick-tunnel; do remove_unit "$svc"; done
[[ "$reused" == 0 ]] && remove_unit cloudflared
systemctl daemon-reload >/dev/null 2>&1 || true
# BBR：有用户原文件备份则还原，有原始参数记录则恢复；只删带标记的脚本 conf，不猜 cubic
bbr_conf=/etc/sysctl.d/99-argo-node-bbr.conf
if [[ -f /etc/argo-node/bbr-conf-orig.txt ]]; then
  cp -a /etc/argo-node/bbr-conf-orig.txt "$bbr_conf" && sysctl -p "$bbr_conf" >/dev/null 2>&1 || true
elif [[ -f "$bbr_conf" && "$(head -1 "$bbr_conf" 2>/dev/null)" == "# ArgoX-nd managed" ]]; then
  rm -f "$bbr_conf"
fi
if [[ -f /etc/argo-node/bbr-prev.txt ]]; then
  cc="$(sed -n 's/^tcp_congestion_control=//p' /etc/argo-node/bbr-prev.txt | head -1)"
  qd="$(sed -n 's/^default_qdisc=//p' /etc/argo-node/bbr-prev.txt | head -1)"
  [[ -n "$cc" ]] && sysctl -w "net.ipv4.tcp_congestion_control=$cc" >/dev/null 2>&1 || true
  [[ -n "$qd" ]] && sysctl -w "net.core.default_qdisc=$qd" >/dev/null 2>&1 || true
fi
# apt 源曾被临时禁用则恢复
if [[ ! -f /etc/apt/sources.list.d/cloudflared.list && -f /etc/apt/sources.list.d/cloudflared.list.bak-argo ]]; then
  mv /etc/apt/sources.list.d/cloudflared.list.bak-argo /etc/apt/sources.list.d/cloudflared.list \
    && echo "已恢复被临时禁用的 cloudflared apt 源"
fi
rm -rf /usr/local/argo-node
if [[ "$keep" == 1 ]]; then
  echo "有还原失败，保留 /etc/argo-node/unit-orig 备份，其余配置已删；修复后手动恢复再删该目录" >&2
  find /etc/argo-node -mindepth 1 -maxdepth 1 ! -name unit-orig -exec rm -rf {} + 2>/dev/null || true
else
  rm -rf /etc/argo-node
fi
[[ "$reused" == 0 && "$owned" == 1 ]] && rm -rf /etc/cloudflared
rm -f /usr/ArgoX-nd-summary.txt /usr/ArgoX-nd-clash.yaml
echo "卸载完成（面板 Tunnel 自己删）"
