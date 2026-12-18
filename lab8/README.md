# ЛР №8 — 802.1X / RADIUS (FreeRADIUS у Docker)

## Файли
| Файл | Навіщо |
|---|---|
| `config/users` | користувачі (кроки 3): student, teacher (VLAN 20), blocked |
| `config/clients.conf` | NAS-клієнт test-nas, secret `testing123` (крок 4) |
| `docker-compose.yml` | запуск сервера в debug-режимі (кроки 1, 5) |
| `run_lab.sh` | весь сценарій: запуск, radtest, accounting, 5 прикладів помилок, витяг із debug-логу |
| `radius_client.py` | свій мінімальний RADIUS-клієнт: показує структуру пакета (питання захисту №3) |

## Швидкий запуск
    bash run_lab.sh                       # усе разом
    # або вручну:
    docker compose up -d
    docker exec freeradius radtest student password123 127.0.0.1 0 testing123
    docker logs -f freeradius             # debug-лог (-X)

Очікувано: `Received Access-Accept ... Reply-Message = "Hello, student"`.

## radius_client.py (Python 3, без бібліотек)
Усередині контейнера немає python, тому запускай з хоста. Адреса хоста для контейнера — не 127.0.0.1,
тож для цього додай у `config/clients.conf` ще один клієнт (IP-адресу шлюзу docker-мережі
дивись у логах: "Ignoring request ... from unknown client X.X.X.X"):

    client host-test { ipaddr = X.X.X.X
                       secret = testing123 }

    python3 radius_client.py student password123 -s 127.0.0.1 -k testing123 -v
    python3 radius_client.py student - --acct start -k testing123

## Якщо щось не так
* Каталог конфігів в образі `freeradius/freeradius-server` — `/etc/freeradius/` (у Debian-пакеті —
  `/etc/freeradius/3.0/`). Перевірка: `docker exec freeradius ls /etc/freeradius`. Якщо в тебе `3.0`,
  поправ шляхи в `docker-compose.yml` і `run_lab.sh`.
* `freeradius -X` усередині вже працюючого контейнера не стартує — порт 1812 зайнятий. Тому сервер
  одразу запускається з `-X` як головний процес.
* Стандартний клієнт `localhost` (127.0.0.1) з образу вже існує, а дубль з тією самою IP дає
  `Failed to add duplicate client`. Тому `clients.conf` підміняється повністю.
