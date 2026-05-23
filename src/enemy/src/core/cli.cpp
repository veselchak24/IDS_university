#include "core/api.hpp"

#include "core/logging.hpp"

#include <iostream>
#include <stdexcept>
#include <string>

bool enemy_parse_args(int argc, char** argv, EnemyOptions& opts) {
  try {
    for (int i = 1; i < argc; ++i) {
      const std::string arg = argv[i];
      auto take_value = [&](const char* name) -> std::string {
        if (i + 1 >= argc) {
          throw std::runtime_error(std::string("нет значения для ") + name);
        }
        return argv[++i];
      };

      if (arg == "--list") {
        opts.list = true;
      } else if (arg == "--attack") {
        opts.attack = take_value("--attack");
      } else if (arg == "--target") {
        opts.target = take_value("--target");
        opts.target_set = true;
      } else if (arg == "--iface") {
        opts.iface = take_value("--iface");
      } else if (arg == "--iface-index") {
        opts.iface_index = std::stoi(take_value("--iface-index"));
      } else if (arg == "--baseline") {
        opts.baseline_path = take_value("--baseline");
      } else if (arg == "--gateway-ip") {
        opts.gateway_ip = take_value("--gateway-ip");
        opts.gateway_set = true;
      } else if (arg == "--victim-ip") {
        opts.victim_ip = take_value("--victim-ip");
      } else if (arg == "--spoof-src") {
        opts.spoof_src = take_value("--spoof-src");
      } else if (arg == "--count") {
        opts.count = std::stoi(take_value("--count"));
      } else if (arg == "--ports") {
        opts.port_count = std::stoi(take_value("--ports"));
      } else if (arg == "--delay-ms") {
        opts.delay_ms = std::stoi(take_value("--delay-ms"));
      } else if (arg == "--pause") {
        opts.pause_on_exit = true;
      } else if (arg == "--cli") {
        opts.cli = true;
      } else if (arg == "-h" || arg == "--help") {
        opts.help = true;
        enemy_usage(argv[0], std::cerr);
        return false;
      } else {
        enemy_log() << "Неизвестный аргумент: " << arg << '\n';
        return false;
      }
    }
    return true;
  } catch (const std::exception& e) {
    enemy_log_line(e.what());
    return false;
  }
}
