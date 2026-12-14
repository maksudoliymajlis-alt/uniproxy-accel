#!/bin/sh
set -eu
iptables -t nat -N YANDEX_FASTDIAL 2>/dev/null || iptables -t nat -F YANDEX_FASTDIAL
iptables -t nat -A YANDEX_FASTDIAL -m mark --mark 0x59 -j RETURN
iptables -t nat -A YANDEX_FASTDIAL -d 213.180.193.76/32 -p tcp --dport 443 -j REDIRECT --to-ports 8445
iptables -t nat -A YANDEX_FASTDIAL -d 213.180.204.80/32 -p tcp --dport 443 -j REDIRECT --to-ports 8445
iptables -t nat -C OUTPUT -p tcp --dport 443 -j YANDEX_FASTDIAL 2>/dev/null || \
  iptables -t nat -I OUTPUT 1 -p tcp --dport 443 -j YANDEX_FASTDIAL
