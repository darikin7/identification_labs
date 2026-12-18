#!/usr/bin/env bash
# ЛР №8 — повний сценарій: запуск, автентифікація, debug, помилки.
# Запуск:  bash run_lab.sh        (потрібні Docker і права на docker)
set -u
cd "$(dirname "$0")"
IMG=freeradius/freeradius-server:latest
NAME=freeradius
hr() { printf '\n========== %s ==========\n' "$1"; }

hr "1. Запуск FreeRADIUS у Docker (debug-режим, конфіги з ./config)"
docker rm -f "$NAME" >/dev/null 2>&1
docker run -d --name "$NAME" \
  -p 1812:1812/udp -p 1813:1813/udp \
  -v "$PWD/config/clients.conf:/etc/freeradius/clients.conf:ro" \
  -v "$PWD/config/users:/etc/freeradius/mods-config/files/authorize:ro" \
  "$IMG" -X
echo "Чекаємо старту сервера..."
for i in $(seq 1 30); do
  docker logs "$NAME" 2>&1 | grep -q "Ready to process requests" && break
  sleep 1
done
docker logs "$NAME" 2>&1 | grep -E "Ready to process|Listening on|Error|duplicate" | head

hr "2-4. Користувачі та NAS (config/users, config/clients.conf)"
docker exec "$NAME" sh -c 'grep -v "^#" /etc/freeradius/mods-config/files/authorize | grep -v "^$"'
docker exec "$NAME" sh -c 'grep -v "^#" /etc/freeradius/clients.conf | grep -v "^$"'

hr "6. Успішна автентифікація (radtest)"
docker exec "$NAME" radtest student password123 127.0.0.1 0 testing123

hr "Authorization: teacher -> VLAN 20 у відповіді"
docker exec "$NAME" radtest teacher 'Teach3r!2026' 127.0.0.1 0 testing123

hr "Accounting (порт 1813): Start"
echo "User-Name=student, Acct-Status-Type=Start, Acct-Session-Id=lab8-1, NAS-IP-Address=127.0.0.1" \
  | docker exec -i "$NAME" radclient -x 127.0.0.1:1813 acct testing123
sleep 1
docker exec "$NAME" sh -c 'cat /var/log/freeradius/radacct/127.0.0.1/detail-* 2>/dev/null | tail -12'

hr "6. ПРИКЛАДИ ПОМИЛОК"
echo "--- а) неправильний пароль -> Access-Reject"
docker exec "$NAME" radtest student WRONGPASS 127.0.0.1 0 testing123
echo "--- б) неіснуючий користувач -> Access-Reject"
docker exec "$NAME" radtest nobody password123 127.0.0.1 0 testing123
echo "--- в) заблокований обліковий запис (Auth-Type := Reject)"
docker exec "$NAME" radtest blocked blocked123 127.0.0.1 0 testing123
echo "--- г) неправильний shared secret -> відповіді немає (~10 с)"
docker exec "$NAME" radtest student password123 127.0.0.1 0 WRONGSECRET
echo "--- д) запит від невідомого NAS (інший контейнер, IP != 127.0.0.1)"
SRV_IP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$NAME")
docker run --rm "$IMG" radtest student password123 "$SRV_IP" 0 testing123

hr "5. Ключові рядки з debug-логу сервера"
docker logs "$NAME" 2>&1 | grep -E \
  "Received Access-Request|Login OK|Login incorrect|Sent Access-(Accept|Reject)|Shared secret is incorrect|unknown client|No such user|Auth-Type|Cleartext-Password" \
  | tail -40
echo
echo "Повний debug-лог:   docker logs $NAME"
echo "Зупинка:            docker rm -f $NAME"
