#include "app/cliOptions.hpp"

#include "capture/interfaceSelector.hpp"
#include "core/idsException.hpp"

#include <iostream>

namespace {

std::string take_arg(int argc, char** argv, int& i) {
  if (i + 1 >= argc) {
    throw IdsException(std::string("нет значения для ") + argv[i]);
  }
  return argv[++i];
}

}  // namespace

bool cliOptionsImplyConsole(const CliOptions& opts) {
  return opts.cli || opts.list_only || !opts.read_file.empty() || !opts.iface.empty() ||
         !opts.ifaces.empty() || opts.iface_index >= 0 || opts.iface_all ||
         !opts.iface_match.empty();
}

void printUsage(const char* argv0) {
  std::cerr << "Использование:\n"
            << "  " << argv0 << "              (GUI по умолчанию, если собран SDL2)\n"
            << "  " << argv0 << " --cli ...    консольный режим\n"
            << "  " << argv0 << " --list [--verbose]\n"
            << "  " << argv0
            << " [--iface <имя> | --iface-index N | --ifaces a,b | --iface-all | --iface-match "
               "шаблон]\n"
            << "  " << argv0 << " --read <файл.pcap> [--bpf <выражение>] [--count N]\n"
            << "Параметры:\n"
            << "  --mode nids|hips|all\n"
            << "  --baseline <путь>   baseline (по умолчанию config/baseline.json)\n"
            << "  --rules <путь>      правила YAML (по умолчанию config/rules.yaml)\n"
            << "  --no-rules          отключить движок правил\n"
            << "  --log <путь>        файл журнала предупреждений\n"
            << "  --block             блокировать inbound IP источника (брандмауэр Windows, admin)\n"
            << "  --no-block-cleanup  не удалять правила IDS-Block-* при выходе\n"
            << "  --trace             краткий дамп разобранных TCP/ARP (консоль + GUI)\n"
            << "  --include-loopback  включить loopback в --iface-all\n"
            << "  --syn-threshold N   порог запросов на подключение к одному адресату (40)\n"
            << "  --port-scan-threshold N уникальных портов (20)\n"
            << "  --window-ms M       окно анализа, мс (1000)\n";
}

bool parseCliOptions(int argc, char** argv, CliOptions& out) {
  for (int i = 1; i < argc; ++i) {
    std::string a = argv[i];
    if (a == "--cli") {
      out.cli = true;
    } else if (a == "--list") {
      out.list_only = true;
    } else if (a == "--verbose") {
      out.list_verbose = true;
    } else if (a == "--iface") {
      out.iface = take_arg(argc, argv, i);
    } else if (a == "--iface-index") {
      out.iface_index = std::stoi(take_arg(argc, argv, i));
    } else if (a == "--ifaces") {
      out.ifaces = parseIfaceListArg(take_arg(argc, argv, i));
    } else if (a == "--iface-all") {
      out.iface_all = true;
    } else if (a == "--iface-match") {
      out.iface_match = take_arg(argc, argv, i);
    } else if (a == "--include-loopback") {
      out.include_loopback = true;
    } else if (a == "--read") {
      out.read_file = take_arg(argc, argv, i);
    } else if (a == "--bpf") {
      out.bpf = take_arg(argc, argv, i);
    } else if (a == "--count") {
      out.max_packets = std::stoi(take_arg(argc, argv, i));
    } else if (a == "--syn-threshold") {
      out.syn_threshold = static_cast<std::size_t>(std::stoul(take_arg(argc, argv, i)));
    } else if (a == "--port-scan-threshold") {
      out.port_scan_threshold = static_cast<std::size_t>(std::stoul(take_arg(argc, argv, i)));
    } else if (a == "--window-ms") {
      out.window_ms = static_cast<std::uint64_t>(std::stoull(take_arg(argc, argv, i)));
    } else if (a == "--mode") {
      out.mode = take_arg(argc, argv, i);
    } else if (a == "--baseline") {
      out.baseline_path = take_arg(argc, argv, i);
    } else if (a == "--rules") {
      out.rules_path = take_arg(argc, argv, i);
    } else if (a == "--no-rules") {
      out.rules_path.clear();
    } else if (a == "--log") {
      out.log_path = take_arg(argc, argv, i);
    } else if (a == "--block") {
      out.block_traffic = true;
    } else if (a == "--no-block-cleanup") {
      out.block_cleanup_on_exit = false;
    } else if (a == "--trace") {
      out.packet_trace = true;
    } else if (a == "-h" || a == "--help") {
      printUsage(argv[0]);
      return false;
    } else {
      throw IdsException("Неизвестный аргумент: " + a);
    }
  }
  return true;
}
