#!/usr/bin/env bash
# ArgoX-nd 卸载：删服务与配置；面板 Tunnel 自己删
# 复用已有 Tunnel 安装时有标记 /etc/argo-node/reused-tunnel：
# cloudflared 是原有服务，卸载保留不删
set -u
[[ $EUID -eq 0 ]] || { echo "请用 root 运行：sudo bash $0" >&2; exit 1; }
reused=0
[[ -f /etc/argo-node/reused-tunnel ]] && reused=1
if [[ "$reused" == 1 ]]; then
  echo "将删除：服务 argo-node / argo-node-sub / argo-dispatch / argo-quick-tunnel、/usr/local/argo-node、/etc/argo-node、汇总与 Clash 配置、BBR 配置"
  echo "检测到复用已有 Tunnel：保留 cloudflared 服务与 /etc/cloudflared 不动"
else
  echo "将删除：服务 argo-node / argo-node-sub / argo-dispatch / argo-quick-tunnel、cloudflared 服务及 /etc/cloudflared（含 token 配置）、/usr/local/argo-node、/etc/argo-node、汇总与 Clash 配置、BBR 配置"
fi
echo "Cloudflare 面板里的 Tunnel 与路由要自己删"
read -r -p "输入 yes 确认删除: " ans || true
[[ "$ans" == yes ]] || { echo "已取消"; exit 0; }
for svc in argo-node argo-node-sub argo-dispatch argo-quick-tunnel; do
  systemctl disable --now "$svc" >/dev/null 2>&1 || true
  rm -f "/etc/systemd/system/$svc.service"
done
if [[ "$reused" == 0 ]]; then
  systemctl disable --now cloudflared >/dev/null 2>&1 || true
  rm -f /etc/systemd/system/cloudflared.service
fi
systemctl daemon-reload
rm -f /etc/sysctl.d/99-argo-node-bbr.conf
sysctl -w net.ipv4.tcp_congestion_control=cubic >/dev/null 2>&1 || true
rm -rf /usr/local/argo-node /etc/argo-node
[[ "$reused" == 0 ]] && rm -rf /etc/cloudflared
rm -f /usr/ArgoX-nd-summary.txt /usr/ArgoX-nd-clash.yaml
echo "卸载完成（面板 Tunnel 自己删）"
