#include "core/api.hpp"

#include "core/logging.hpp"

#include <windows.h>

#include <iostream>
#include <limits>
#include <string>

void enemy_setup_console_utf8() {
  SetConsoleOutputCP(CP_UTF8);
  SetConsoleCP(CP_UTF8);
}

void enemy_usage(const char* argv0, std::ostream& out) {
  out << "Генератор сетевых сценариев для проверки IDS\n\n"
      << "Использование:\n"
      << "  " << argv0 << " --list\n"
      << "  " << argv0 << " --attack <имя> [параметры]\n\n"
      << "Атаки (имя для --attack):\n"
      << "  syn-flood     шторм подключений: много запросов на подключение к --target\n"
      << "  port-scan     скан портов: запросы на подключение к разным портам\n"
      << "  tcp-rst       поддельный сброс TCP с нового IP\n"
      << "  arp-gateway   подмена MAC шлюза (ARP)\n"
      << "  arp-conflict  один IP, два MAC (ARP)\n"
      << "  hips-arp-table  HIPS: два MAC на IP в кэше\n"
      << "  hips-dhcp     HIPS: MAC DHCP ≠ baseline\n"
      << "  all           все сценарии по очереди\n\n"
      << "Опции:\n"
      << "  --target IP          цель TCP (по умолчанию 192.168.1.1)\n"
      << "  --iface-index N      индекс из --list (справочно)\n"
      << "  --gateway-ip IP      IP шлюза из config/baseline.json\n"
      << "  --baseline PATH      baseline.json (config/baseline.json)\n"
      << "  --victim-ip IP       IP для arp-conflict (по умолчанию = gateway-ip)\n"
      << "  --spoof-src IP       источник для tcp-rst (по умолчанию 10.254.254.254)\n"
      << "  --count N            пакетов/попыток для syn-flood (50)\n"
      << "  --ports N            портов для port-scan (30)\n"
      << "  --delay-ms MS        пауза между шагами сценария «все» (800)\n"
      << "  --pause              ждать Enter перед выходом\n"
      << "  --cli                консоль (без окна SDL)\n\n"
      << "Без аргументов: окно SDL (если собран с UI).\n\n"
      << "Пример:\n"
      << "  " << argv0 << " --list\n"
      << "  " << argv0 << " --attack all --gateway-ip 192.168.1.1 --target 192.168.1.100\n";
}

bool enemy_cli_options_imply_console(const EnemyOptions& opts) {
  return opts.cli || opts.list;
}

void enemy_pause_console() {
  enemy_log_line("\nНажмите Enter для выхода...");
  std::cin.clear();
  std::cin.ignore((std::numeric_limits<std::streamsize>::max)(), '\n');
  std::string line;
  std::getline(std::cin, line);
}
