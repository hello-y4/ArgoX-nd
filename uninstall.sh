#!/usr/bin/env bash
# ArgoX-nd 卸载：删服务与配置，保留备份；面板 Tunnel 自己删
set -u
[[ $EUID -eq 0 ]] || { echo "请用 root 运行：sudo bash $0" >&2; exit 1; }
echo "将删除：服务 argo-node / argo-node-sub / argo-dispatch / argo-quick-tunnel、cloudflared 服务及 /etc/cloudflared（含 token 配置）、/usr/local/argo-node、/etc/argo-node、汇总与 Clash 配置、BBR 配置"
echo "保留：/root/argo-node-backup-* 备份；Cloudflare 面板里的 Tunnel 与路由要自己删"
read -r -p "输入 yes 确认删除: " ans || true
[[ "$ans" == yes ]] || { echo "已取消"; exit 0; }
for svc in argo-node argo-node-sub argo-dispatch argo-quick-tunnel cloudflared; do
  systemctl disable --now "$svc" >/dev/null 2>&1 || true
  rm -f "/etc/systemd/system/$svc.service"
done
systemctl daemon-reload
rm -f /etc/sysctl.d/99-argo-node-bbr.conf
sysctl -w net.ipv4.tcp_congestion_control=cubic >/dev/null 2>&1 || true
rm -rf /usr/local/argo-node /etc/argo-node /etc/cloudflared
rm -f /root/argo-node-summary.txt /root/argo-node-clash.yaml
echo "卸载完成（备份保留；面板 Tunnel 自己删）"
