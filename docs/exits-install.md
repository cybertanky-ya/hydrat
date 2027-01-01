<p align="center"><b>Русский</b></p>

# Установка выходов через интерфейсы хоста

Выход типа `iface` — это сетевой интерфейс, поднятый **на хосте** (WireGuard, AmneziaWG, TUN от OpenVPN/sing-box, цепочки WARP и т.п.), через который Hydrat маршрутизирует трафик клиентов наравне с VLESS и Tor. Контейнеры при этом не получают ни хостовых интерфейсов, ни `privileged`, ни `network_mode: host`: трафик идёт через veth-пару с fwmark-маршрутизацией и fail-closed blackhole-таблицами.

Это руководство описывает установку **хостовой части**. Как добавлять и использовать выходы — в [руководстве по выходам](exits.md). Архитектура — в [architecture.md](architecture.md), эксплуатация — в [operations.md](operations.md).

## Требования

- Linux-хост с Docker Engine и Compose v2, на котором уже развёрнут Hydrat (см. [README](../README.md#быстрый-запуск)).
- `root`-доступ на хосте: скрипт настраивает маршруты, nftables и veth от имени root.
- Пакеты: `jq`, `iproute2` (`ip`), `nftables` (или `iptables` — запасной путь для правила DOCKER-USER), `util-linux` (`nsenter`, `flock`), `procps` (`sysctl`), `docker`.
- Для диагностики WG/AWG-туннелей: `amneziawg-tools` (`awg`) и/или `wireguard-tools` (`wg`) — в зависимости от типа туннеля. Без них выходы работают, но в `status.json` не будет `endpoint` и возраста handshake.
- Обычное современное ядро (veth, policy routing по fwmark, nftables). Проверено на Debian 13, ядро 6.12.

Известное ограничение ядра: **метка пакета (`skb->mark`) срезается при пересечении veth между network namespaces**. Поэтому выход идентифицируется на хосте не по метке, а по source-адресу (см. ниже) — это уже учтено в скрипте, вручную ничего настраивать не нужно.

## Шаг 1. Поднимите туннели на хосте

Туннель должен быть поднят и иметь живой handshake **до** регистрации выхода в панели.

**Критично:** в конфиге туннеля укажите `Table = off` (для `awg-quick`/`wg-quick`):

```ini
[Interface]
...
Table = off
```

Без `Table = off` у `wg-quick`/`awg-quick` включается режим `Table = auto`: утилита добавляет policy-правила и default-маршрут через туннель и **перехватывает маршрутизацию всего хоста** — сервер может потерять связь (проверено: ВМ отключалась от сети целиком). Hydrat'у default-маршрут туннеля не нужен: трафик выходов направляется отдельными fwmark-правилами в таблицы `44NN`, а собственный трафик хоста не должен зависеть от туннеля.

Поднимите туннель и проверьте состояние:

```sh
awg-quick up /root/warp1.conf        # или wg-quick up <conf>
awg show warp1 latest-handshakes     # свежий handshake (не 0)
ip -br link show warp1               # интерфейс UP
```

Для TUN-интерфейсов (OpenVPN, sing-box) handshake нет — достаточно `UP`/`UNKNOWN` и carrier. MTU туннеля задавайте в его конфиге с учётом накладных расходов инкапсуляции (например, 1280–1420 для WG/AWG); MSS для транзитного TCP вырезает Hydrat.

Интерфейс может быть поднят и позже регистрации — в панели его можно указать вручную («или введите имя вручную»); до появления интерфейса выход будет в fail-closed blackhole.

## Шаг 2. Установите скрипт и systemd-юниты

Скрипт и юниты входят в состав релиза:

- `scripts/hydrat-exit-router.sh` — идемпотентный reconcile: читает `plan.json`, настраивает veth-пару, правила и таблицы на хосте и в netns агента, nftables, затем атомарно пишет `status.json` и `inventory.json`.
- `scripts/hydrat-exit-watcher.sh` — long-running служба: по событиям `docker events` (`start` контейнера gateway) запускает oneshot-скрипт, чтобы маршруты восстанавливались сразу после рестарта контейнеров.

Скопируйте в постоянный путь (далее — `/opt/hydrat/scripts`; путь произвольный, главное — согласовать его с юнитами):

```sh
install -d /opt/hydrat/scripts
install -m 0755 scripts/hydrat-exit-router.sh scripts/hydrat-exit-watcher.sh /opt/hydrat/scripts/
```

Установите юниты из `scripts/systemd/`, подставив свой путь и `DATA_DIR` (он должен совпадать с `DATA_DIR` из `.env` Compose — каталог, смонтированный контейнеру в `/data`):

```sh
sed -e 's|/opt/hydrat-dev|/opt/hydrat|g' scripts/systemd/hydrat-exit-router.service > /etc/systemd/system/hydrat-exit-router.service
# аналогично hydrat-exit-router.timer и hydrat-exit-watcher.service
systemctl daemon-reload
systemctl enable --now hydrat-exit-router.timer hydrat-exit-watcher.service
```

Что важно в юнитах:

- `Environment=DATA_DIR=...` — каталог с `exits/plan.json`, `status.json`, `inventory.json`.
- `CapabilityBoundingSet`/`AmbientCapabilities`: `CAP_NET_ADMIN` (ip/nft/sysctl), `CAP_SYS_ADMIN`+`CAP_SYS_PTRACE` (`nsenter` в netns агента), `CAP_CHOWN`+`CAP_DAC_OVERRIDE` — передача каталога `exits` контроллеру и запись `status.json` после передачи. **Не урезайте их** без необходимости: без `CAP_CHOWN` контроллер не сможет писать `plan.json` (см. диагностику ниже).
- Переменные `HYDRAT_EXITS_UID`/`HYDRAT_EXITS_GID` (по умолчанию `10001:10001`) — uid/gid контейнера controller, которому передаётся каталог `exits`. Если вы меняете `user:` в Compose, задайте их в `Environment` юнита.
- `HYDRAT_CONTAINER` (необязательно) — имя контейнера gateway; по умолчанию определяется по label `com.docker.compose.service=gateway`.
- Таймер: `OnBootSec=1min`, далее каждые 30 с — страховочный reconcile. Oneshot-сервис защищён lock-файлом `/run/lock/hydrat-exit-router.lock`.

## Шаг 3. Включите выходы в Hydrat

В `config/config.yml` (монтируется в контейнеры) блок `exits` уже присутствует:

```yaml
exits:
  enabled: true
  dir: /data/exits
  mark_base: 1213792256      # 0x48590000
  mark_mask: 4294901760      # 0xFFFF0000
  table_base: 4400
  agent_table: 4400
  agent_rule_prio: 9999
  veth_host: veth-hy-h
  veth_container: veth-hy-c
  veth_host_ip: 169.254.77.1/24
  veth_container_ip: 169.254.77.2/24
  default_handshake_timeout_sec: 180
  status_stale_threshold: 5m
```

Менять значения обычно не нужно. `/24`-подсеть veth нужна для per-exit source-адресов `169.254.77.<2+id>` (максимум 252 выхода). После правки конфига перезапустите controller: `docker compose up -d controller`.

Контейнеру gateway дополнительные привилегии не требуются: mark ставит Xray внутри контейнера (у него уже есть `NET_ADMIN`), а veth-пару в netns агента заводит хостовый скрипт через `nsenter`.

## Шаг 4. Проверка

1. Службы: `systemctl status hydrat-exit-router.timer hydrat-exit-watcher.service`; в журнале oneshot'а — `applied plan generation=N active_exits=M`.
2. Файлы: в `DATA_DIR/exits/` появятся `status.json` и `inventory.json` (пишет скрипт) сразу после первого reconcile; `plan.json` (пишет controller) — при первом же reconcile после старта, даже с пустым списком выходов, и обновляется при добавлении/изменении выходов.
3. Маршруты на хосте: `ip rule show | grep 44` (правила `44NN`), `ip route show table 44NN` (`blackhole default metric 1000` + `default dev <iface>`), `nft list table inet hydrat_exit` (цепочки `prerouting`, `forward`, `postrouting`).
4. Панель: раздел **«Выходы-интерфейсы»** — список хостовых интерфейсов (inventory) и формы добавления выхода.

## Обновление и откат

- Скрипты и юниты обновляются вместе с релизом Hydrat: после обновления файлов перезапустите oneshot один раз (`systemctl start hydrat-exit-router.service`). Юниты из нового релиза перезаписывают так же, как при установке; при изменению `CapabilityBoundingSet`/`Environment` выполните `systemctl daemon-reload`.
- Полный откат: `systemctl disable --now hydrat-exit-router.timer hydrat-exit-watcher.service`, затем удалить правила и таблицы: `ip rule del pref 44NN` и `ip route flush table 44NN` для каждого `NN`, `nft delete table inet hydrat_exit`, `ip link del veth-hy-h` (пара удалится вместе с пиром). Разрешающие правила DOCKER-USER для `veth-hy-h` скрипт не удаляет — они безвредны без пары, но можете убрать их вручную (`nft -a list chain ip filter DOCKER-USER`, затем `nft delete rule ...`).

## Диагностика установки

| Симптом | Причина и решение |
| --- | --- |
| `chown ... Operation not permitted` в журнале oneshot'а | Юнит без `CAP_CHOWN` — переустановите юнит из релиза, `daemon-reload`. |
| В логах controller `exit plan sync ... permission denied` (агрегируется раз в минуту) | Каталог `exits` не передан контроллеру: проверьте `CAP_CHOWN`/`HYDRAT_EXITS_UID/GID` и что controller работает от uid 10001. |
| `hydrat agent PID not found` | Gateway ещё не запущен; таймер повторит через 30 с, watcher сработает на старте контейнера. |
| `invalid plan file` | `plan.json` повреждён (controller пишет атомарно, так бывает редко); перезапустите controller — план перепишется. |
| `status.json` не обновляется > 5 минут | Смотри таймер (`systemctl list-timers`); выходы в это время помечаются `status_stale` и не квалифицируются. |
