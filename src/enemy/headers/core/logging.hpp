#pragma once

#include <iostream>
#include <string>

std::ostream& enemy_log();
void enemy_log_line(const std::string& line);

class EnemyLogScope {
 public:
  explicit EnemyLogScope(std::ostream* stream);
  ~EnemyLogScope();

  EnemyLogScope(const EnemyLogScope&) = delete;
  EnemyLogScope& operator=(const EnemyLogScope&) = delete;

 private:
  std::ostream* previous_{nullptr};
};
