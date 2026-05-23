#pragma once

#include "core/options.hpp"

#include <iosfwd>
#include <string>
#include <vector>

std::vector<EnemyIface> enemy_list_interfaces();
void enemy_print_interfaces(std::ostream& out);
std::string resolve_iface(const EnemyOptions& opts, bool allow_auto);
void fill_target_defaults(EnemyOptions& opts);
void apply_network_defaults(EnemyOptions& opts, const std::string& iface_name);
void log_selected_iface(const std::string& iface);
