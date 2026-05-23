#include "core/logging.hpp"

#include <iostream>

namespace {

std::ostream* g_log = &std::cerr;

}  // namespace

std::ostream& enemy_log() { return *g_log; }

void enemy_log_line(const std::string& line) { enemy_log() << line << '\n'; }

EnemyLogScope::EnemyLogScope(std::ostream* stream) : previous_(g_log) {
  g_log = stream != nullptr ? stream : &std::cerr;
}

EnemyLogScope::~EnemyLogScope() { g_log = previous_; }
