#pragma once

#include "core/options.hpp"

#include <iosfwd>
#include <string>
#include <vector>

void enemy_setup_console_utf8();
void enemy_usage(const char* argv0, std::ostream& out);
bool enemy_parse_args(int argc, char** argv, EnemyOptions& opts);
bool enemy_cli_options_imply_console(const EnemyOptions& opts);
void enemy_print_interfaces(std::ostream& out);
std::vector<EnemyIface> enemy_list_interfaces();
void enemy_pause_console();
void enemy_init_winsock();
void enemy_cleanup_winsock();
bool enemy_run(EnemyOptions opts, std::ostream* log = nullptr);

#if defined(IDS_ENEMY_HAS_UI)
int enemy_run_ui();
#endif
