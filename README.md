# IDS — обнаружение вторжений

Приложение на C++ с **Npcap SDK**: захват с сетевых адаптеров, разбор трафика и эвристики NIDS/HIPS.

## Требования

- CMake 3.16+
- Компилятор C++17
- Windows 10/11
- [Npcap](https://npcap.com/) (режим совместимости WinPcap API)
- Npcap SDK в `include/npcap` (или `NPCAP_SDK` / `NPCAPDIR`)
- Для UI: SDL2 + SDL2_ttf (`include/sdl2`, vcpkg или FetchContent через CMake)

## Сборка

```powershell
cmake -S . -B build
cmake --build build --config Release
ctest --test-dir build -C Release
```

Исполняемые файлы: `build/bin/Release/ids.exe`, `build/bin/Release/ids_enemy.exe`.

## Запуск

Графический интерфейс (по умолчанию, если собран SDL2):

```powershell
.\build\bin\Release\ids.exe
```

Консоль:

```powershell
.\build\bin\Release\ids.exe --cli --list --verbose
.\build\bin\Release\ids.exe --cli --iface-index 0 --mode all
.\build\bin\Release\ids.exe --cli --iface-match "*Ethernet*"
.\build\bin\Release\ids.exe --cli --read .\capture.pcap --count 10000
.\build\bin\Release\ids.exe --cli --mode all --log alerts.log --baseline config\baseline.json
.\build\bin\Release\ids.exe --trace
.\build\bin\Release\ids.exe --cli --iface-index 0 --mode all --trace
```

Учебный генератор атак (от администратора):

```powershell
.\build\bin\Release\ids_enemy.exe
```

## Справочник CLI (ids.exe)


| Аргумент                | Значение        | Описание                                               |
| ----------------------- | --------------- | ------------------------------------------------------ |
| *(без аргументов)*      | —               | GUI SDL2 (если собран; иначе укажите `--cli`)          |
| `--cli`                 | —               | Консольный режим                                       |
| `--list`                | —               | Список адаптеров Npcap и выход                         |
| `--verbose`             | с `--list`      | Подробный список (описание, адреса)                    |
| `--iface`               | имя             | Один адаптер по имени Npcap                            |
| `--iface-index`         | N               | Адаптер по индексу из `--list`                         |
| `--ifaces`              | a,b,c           | Несколько адаптеров через запятую                      |
| `--iface-all`           | —               | Все не-loopback адаптеры                               |
| `--iface-match`         | шаблон          | Glob по имени/описанию (`*Ethernet`*)                  |
| `--include-loopback`    | с `--iface-all` | Включить loopback                                      |
| `--read`                | путь.pcap       | Offline-разбор файла                                   |
| `--bpf`                 | выражение       | BPF-фильтр (по умолчанию `ip or arp`)                  |
| `--count`               | N               | Максимум пакетов (-1 — без лимита)                     |
| `--mode`                | nids|hips|all   | Набор детекторов                                       |
| `--baseline`            | путь            | JSON эталона (по умолчанию `config/baseline.json`)     |
| `--rules`               | путь            | YAML правил (по умолчанию `config/rules.yaml`)         |
| `--no-rules`            | —               | Отключить rule engine                                  |
| `--log`                 | путь            | Файл журнала предупреждений                            |
| `--block`               | —               | Inbound block IP источника (брандмауэр Windows, admin) |
| `--no-block-cleanup`    | —               | Не удалять правила `IDS-Block-*` при выходе            |
| `--trace`               | —               | Краткий дамп TCP/ARP в консоль и GUI                   |
| `--syn-threshold`       | N               | Порог запросов на подключение к одному dst (40)        |
| `--port-scan-threshold` | N               | Уникальных портов для port scan (20)                   |
| `--window-ms`           | M               | Окно анализа, мс (1000)                                |
| `-h`, `--help`          | —               | Справка                                                |


## Возможности

### Захват

- любой адаптер Npcap: Ethernet, Wi‑Fi, виртуальные;
- несколько интерфейсов одновременно;
- BPF-фильтр (по умолчанию `ip or arp`).

### NIDS

- шторм запросов на подключение к одному IPv4;
- TCP RST с неизвестного источника;
- сканирование портов;
- ARP: подмена шлюза/DHCP, конфликт IP↔MAC.

### HIPS

- конфликт IP↔MAC в ARP-таблице ОС;
- несоответствие MAC DHCP-сервера эталону.

### Правила и реакции

- `config/rules.yaml` — rule engine;
- реакции: консоль, файл (`--log`), опционально блокировка (`--block`).

## Структура


| Путь            | Назначение                 |
| --------------- | -------------------------- |
| `src/inspector` | основная IDS               |
| `src/enemy`     | генератор учебных атак     |
| `config/`       | baseline, rules, reactions |
| `tests/`        | unit-тесты                 |


## Ограничения

- для `--block` нужны права администратора.

