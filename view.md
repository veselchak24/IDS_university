# Карта реализации атак и защит (IDS + Enemy)

Документ описывает, **в каких файлах** лежит код и **как связаны** учебные атаки (`ids_enemy`) с детекторами (`ids`).

---

## Общая схема

```
Npcap (захват)                    ids_enemy (генерация)
      │                                    │
      ▼                                    ▼
CaptureHub / pcap_session          Winsock connect / pcap_sendpacket
      │                                    │
      ▼                                    ▼
PacketFrame ──► packet_dispatcher ──► ParsedPacket (TCP / ARP)
      │                                    │
      ▼                                    │
IdsEngine::process() ◄── каждый захваченный кадр
      │
      ├── NIDS-детекторы (трафик в сети)
      ├── HIPS-детекторы (таблица ARP ОС)
      └── RuleEngine (YAML-правила)
      │
      ▼
ReactionManager ──► консоль / файл / UI-очередь
```

| Программа | Папка | Исполняемый файл |
|-----------|--------|------------------|
| IDS (защита) | `src/inspector/` | `ids.exe` |
| Enemy (атаки) | `src/enemy/` | `ids_enemy.exe` |

Регистрация детекторов: `src/inspector/src/app/idsSetup.cpp` (`registerNidsDetectors`, `registerHipsDetectors`, `registerRulesEngine`).

Точка входа обработки пакета: `src/inspector/src/core/idsEngine.cpp` → `dispatchPacket()` в `src/inspector/src/parsers/packetDispatcher.cpp`.

---

## Атаки (Enemy) — файлы и механизм

### Точки входа

| Файл | Роль |
|------|------|
| `src/enemy/main.cpp` | CLI или запуск UI |
| `src/enemy/core/runner.cpp` | `enemy_run()` — выбор атаки, интерфейс, вызов реализации |
| `src/enemy/attacks/attack_catalog.cpp` | Описания атак для UI и справки |
| `src/enemy/ui/enemy_ui.cpp` | Кнопки атак, журнал, вызов `enemy_run()` |

### Сеть и инъекция пакетов

| Файл | Роль |
|------|------|
| `src/enemy/net/iface.cpp` | Список адаптеров Npcap, автовыбор, `--target` / шлюз по IP хоста |
| `src/enemy/net/ipv4.cpp` | Парсинг IPv4, эвристика шлюза `x.x.x.1` |
| `src/enemy/packet/frames.cpp` | Сборка Ethernet+ARP и Ethernet+IP+TCP(RST) |
| `src/enemy/packet/checksum.cpp` | IP/TCP checksum |
| `src/enemy/packet/inject.cpp` | `PcapInjector` — `pcap_open` + `pcap_sendpacket` |
| `src/enemy/packet/constants.hpp` | Поддельные MAC: `02:00:00:DE:AD:01`, `02:00:00:BE:EF:02` |

### Реализации атак

| ID (`--attack`) | Файл | Что делает в коде | Ожидаемый алерт IDS |
|-----------------|------|-------------------|---------------------|
| `syn-flood` | `src/enemy/attacks/tcp_attacks.cpp` | Цикл `opts.count` раз: неблокирующий `connect()` на `target:80` (ядро шлёт запросы на подключение) | `syn_burst` (NIDS + правило YAML) |
| `port-scan` | `src/enemy/attacks/tcp_attacks.cpp` | Цикл портов `1..port_count`: `connect()` на каждый порт | `tcp_port_scan` |
| `tcp-rst` | `src/enemy/attacks/pcap_attacks.cpp` | Один кадр RST: источник `spoof_src` (по умолчанию `10.254.254.254`), MAC `kFakeMac`, broadcast | `rst_unknown_ip` |
| `arp-gateway` | `src/enemy/attacks/pcap_attacks.cpp` | 5× ARP Reply: IP = `gateway_ip`, MAC = `kFakeMac`, broadcast | `arp_gateway_spoof` (после обучения MAC в трафике) |
| `arp-conflict` | `src/enemy/attacks/pcap_attacks.cpp` | Два ARP Reply на один IP с разными MAC (`kFakeMac`, `kFakeMac2`) | `arp_ip_mac_conflict` |
| `all` | `src/enemy/attacks/all_scenario.cpp` | Подряд все атаки с паузой `delay_ms` | Все перечисленные |

Диспетчер атак: `src/enemy/core/runner.cpp` (ветки `if (opts.attack == ...)`).

---

## Защита (IDS) — файлы и механизм

### Захват и разбор

| Файл | Роль |
|------|------|
| `src/inspector/capture/captureHub.cpp` | Живой захват или offline `.pcap` |
| `src/inspector/capture/pcapSession.cpp` | Обёртка Npcap |
| `src/inspector/parsers/packetParser.cpp` | IPv4 + TCP из Ethernet |
| `src/inspector/parsers/arpParser.cpp` | ARP из Ethernet |
| `src/inspector/parsers/packetDispatcher.cpp` | EtherType `0x0800` → TCP, `0x0806` → ARP |

### NIDS — анализ сетевого трафика

Регистрация: `register_nids_detectors()` в `src/inspector/app/idsSetup.cpp`.

| rule_id | Файл | Логика | Пороги (по умолчанию) |
|---------|------|--------|------------------------|
| `syn_burst` | `headers/detection/attacks/nids/synBurstDetector.hpp` + `src/.../nids/synBurstDetector.cpp` | Считает запросы на подключение без ответа к одному `dst` в скользящем окне | ≥ 40 запросов / 1 с (`--syn-threshold`, `--window-ms`) |
| `rst_unknown_ip` | `detection/attacks/nids/` | Первый TCP-кадр от `src` с флагом RST | 1 раз на новый IP-источник |
| `tcp_port_scan` | `detection/attacks/nids/` | Уникальные `dport` с одного `src` за окно | ≥ 20 портов |
| `arp_gateway_spoof` | `detection/attacks/nids/` | Смена MAC шлюза в ARP-трафике | `gateway_ip` в baseline |
| `arp_dhcp_spoof` | `detection/attacks/nids/` | Смена MAC DHCP в ARP-трафике | `dhcp_server_ip` в baseline |
| `arp_ip_mac_conflict` | `detection/attacks/nids/` | Один IP — разные MAC в ARP | Только трафик |

Карта: `headers/detection/attacks/attacksIndex.hpp`. Исходники: `src/inspector/src/detection/attacks/nids/`.

### HIPS — состояние хоста (Windows)

Регистрация: `register_hips_detectors()` в `idsSetup.cpp`.

| rule_id | Файл | Логика | Периодичность |
|---------|------|--------|----------------|
| `hips_arp_table_conflict` | `detection/attacks/hips/` | ARP-кэш ОС (или lab override); IP с ≥ 2 MAC | Опрос ~5 с |
| `hips_dhcp_arp_mismatch` | `detection/attacks/hips/` | MAC DHCP в кэше ≠ baseline | То же |

ARP: `src/inspector/src/detection/hips/arpTable.cpp`. Лабораторная подмена: `lab/arp_table_lab.*`.

### Локальная проверка (ids_enemy)

`ids_enemy` собирает Ethernet-кадры и передаёт их в `IdsLabHarness` (библиотека `ids_lab`) — **без Npcap send и без сети**. HIPS-сценарии подменяют таблицу через `ids_lab_set_arp_table()`. Живой захват — только `ids.exe`.

### Правила (rule engine)

| Файл | Роль |
|------|------|
| `config/rules.yaml` | Правила DSL (пример: `syn_count >= 40`) |
| `src/inspector/rules/ruleParser.cpp` | Загрузка YAML |
| `src/inspector/rules/ruleEngine.cpp` | Дублирует подсчёт запросов на подключение к `dst` (параллельно `SynBurstDetector`) |

Правило из `rules.yaml` с `id: syn_burst` даёт второй алерт с тем же смыслом, что и встроенный `SynFloodDetector`.

### Baseline (эталон для ARP)

| Файл | Роль |
|------|------|
| `config/baseline.json` | `gateway_ip`, `dhcp_server_ip`, MAC (или `00:00:00:00:00:00` = взять из ОС) |
| `src/inspector/config/baselineConfig.cpp` | Парсинг JSON |
| `src/inspector/app/idsSetup.cpp` | `sync_baseline_macs_from_os()` — подстановка MAC из ARP Windows |

### Реакции (не блокировка, а уведомление)

| Файл | Роль |
|------|------|
| `src/inspector/reactions/reactionManager.cpp` | Рассылка `Alert` во все sink |
| `src/inspector/reactions/alertSink.cpp` | Консоль, файл (`--log`), файл --log |
| `src/inspector/reactions/uiAlertSink.cpp` | Очередь для GUI |
| `config/reactions.yaml` | Документация: high/critical → console + file |
| `src/inspector/ui/alertFormat.cpp` | Формат строки в UI (русские уровни severity) |

**Важно:** IDS в проекте **не блокирует** трафик — только фиксирует и выводит предупреждения.

---

## Соответствие «атака Enemy → детектор IDS»

| Действие Enemy | Как попадает в IDS | Детектор(ы) |
|----------------|-------------------|-------------|
| Много `connect()` на :80 | Реальные запросы на подключение в захвате Npcap | `SynBurstDetector`, `RuleEngine` (`syn_burst`) |
| `connect()` на порты 1..N | Запросы на подключение к разным `dport` | `TcpPortScanDetector` |
| Поддельный RST с `10.254.254.254` | Кадр виден на адаптере | `RstFromUnknownDetector` |
| ARP «шлюз = левый MAC» | ARP Reply в трафике | `ArpGatewaySpoofDetector`; при накоплении в ОС — `DhcpArpConsistencyDetector` / `ArpTableConflictDetector` |
| Два MAC на один IP в ARP | Два ARP Reply | `ArpIpMacConflictDetector`; в ОС — `ArpTableConflictDetector` |

Для срабатывания ARP-детекторов шлюза нужны согласованные `gateway_ip` / `gateway-ip` в `baseline.json` и у Enemy.

---

## Режимы IDS и какие детекторы активны

Управление: `--mode nids|hips|all` (`src/inspector/app/cliOptions.hpp`).

| Режим | Активные группы |
|-------|-----------------|
| `nids` | TCP + ARP по трафику + rules |
| `hips` | Проверки ARP-таблицы ОС + rules (если включены) |
| `all` | NIDS + HIPS + rules |

Регистрация в `idsApp.cpp` / `idsController.cpp` через `idsSetup.cpp`.

---

## Конфигурация и пороги CLI

| Параметр | Где используется |
|----------|------------------|
| `--syn-threshold` | `SynFloodDetector`, косвенно эталон для rules |
| `--port-scan-threshold` | `TcpPortScanDetector` |
| `--window-ms` | Окно для шторма подключений и port-scan (мкс = ms × 1000) |
| `--baseline` | ARP spoof-детекторы, HIPS DHCP |
| `--rules` / `--no-rules` | `RuleEngine` |
| `--log` | `FileAlertSink` |

Enemy: `--target`, `--gateway-ip`, `--count`, `--ports`, `--spoof-src`, `--iface-index` — см. `src/enemy/core/cli.cpp`, `options.hpp`.

---

## Быстрый указатель по папкам

```
src/enemy/
  attacks/          ← реализации атак (TCP / ARP / сценарий «all»)
  core/runner.cpp   ← запуск атаки
  net/              ← интерфейсы и IP
  packet/           ← сборка и отправка кадров

src/inspector/
  detection/nids/   ← защита по трафику (TCP, ARP)
  detection/hips/   ← защита по ARP-таблице Windows
  rules/            ← YAML-правила
  parsers/          ← разбор пакетов
  capture/          ← Npcap
  reactions/        ← вывод предупреждений
  app/idsSetup.cpp ← связывание всего движка IDS
```

---

## Типичный сценарий проверки

1. Запуск `ids.exe` (admin): режим **«Все»**, тот же адаптер Npcap, **«Старт»**.
2. Запуск `ids_enemy.exe` (admin): тот же `--iface-index`, атака `all` или по одной.
3. В `ids.exe` → панель **«Предупреждения»** появятся строки с `rule_id` из таблиц выше.

Конфиг копируется рядом с `ids.exe`: `build/bin/Debug/config/` (post-build в `CMakeLists.txt`).
