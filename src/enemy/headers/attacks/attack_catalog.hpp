#pragma once

#include <string>
#include <vector>

struct EnemyAttackSpec {
  std::string id;
  std::string button_label;
  std::string title;
  std::string journal_hint;
};

const std::vector<EnemyAttackSpec>& enemy_attack_catalog();
const EnemyAttackSpec* enemy_find_attack(const std::string& id);
std::string enemy_attack_title(const std::string& id);
std::string enemy_attack_journal_hint(const std::string& id);
