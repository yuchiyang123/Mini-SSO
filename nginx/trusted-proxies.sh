#!/bin/sh
# 產生 nginx.conf 會 include 的「信任的代理」名單。由 docker-compose.yml 在啟動
# nginx 之前執行（sh /trusted-proxies.sh && exec nginx ...）。
#
# 名單 = 本機 + Docker 預設的 bridge 網段（172.16.0.0/12）
#        + 這個容器自己所在的網段（自動偵測）
#        + TRUSTED_PROXIES 環境變數額外指定的（逗號分隔的 IP 或 CIDR）
#
# 為什麼要自動偵測：從主機（cloudflared）或主機上其他容器連進來的請求，在這個容器
# 裡看到的來源都是「這個 compose 網路的 gateway」。Docker 的 172.17～172.31 用完
# 之後會改配 192.168.x.x/20，那就不在 172.16.0.0/12 裡了——沒有偵測的話，所有
# 使用者會被算成同一個 IP。
set -eu

out=/etc/nginx/generated
mkdir -p "$out"

own_networks=$(ip -4 route 2>/dev/null | awk '$2 == "dev" { print $1 }')
extra=$(printf '%s' "${TRUSTED_PROXIES:-}" | tr ',' ' ')

: > "$out/realip.conf"
: > "$out/trusted-geo.conf"

for net in 127.0.0.1 172.16.0.0/12 $own_networks $extra; do
    echo "set_real_ip_from $net;" >> "$out/realip.conf"
    echo "$net 1;" >> "$out/trusted-geo.conf"
done

echo "trusted proxies: 127.0.0.1 172.16.0.0/12 $own_networks $extra"
