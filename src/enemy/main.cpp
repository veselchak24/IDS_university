#include "core/api.hpp"

#include <iostream>

int run_enemy_cli(int argc, char** argv) {
  EnemyOptions opts{};
  try {
    if (!enemy_parse_args(argc, argv, opts)) {
      return opts.help ? 0 : 1;
    }
  } catch (const std::exception& e) {
    std::cerr << e.what() << "\n";
    enemy_usage(argv[0], std::cerr);
    if (opts.pause_on_exit) {
      enemy_pause_console();
    }
    return 2;
  }

  if (opts.list) {
    enemy_print_interfaces(std::cout);
    if (opts.pause_on_exit) {
      enemy_pause_console();
    }
    return 0;
  }

  try {
    enemy_init_winsock();
  } catch (const std::exception& e) {
    std::cerr << e.what() << "\n";
    if (opts.pause_on_exit) {
      enemy_pause_console();
    }
    return 1;
  }

  const bool ok = enemy_run(opts);
  enemy_cleanup_winsock();

  if (!ok) {
    std::cerr << "\nОшибка. Попробуйте: ids_enemy.exe --cli --list\n";
  }
  if (opts.pause_on_exit) {
    enemy_pause_console();
  }
  return ok ? 0 : 1;
}

int main(int argc, char** argv) {
  enemy_setup_console_utf8();

#if defined(IDS_ENEMY_HAS_UI)
  if (argc <= 1) {
    return enemy_run_ui();
  }
#endif
  return run_enemy_cli(argc, argv);
}
