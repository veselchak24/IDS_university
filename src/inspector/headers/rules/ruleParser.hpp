#pragma once

#include <cstddef>
#include <string>
#include <vector>

struct RuleDefinition {
  std::string id;
  std::size_t maxCount{};
  std::string severity;
  std::string message;
};

/// Загрузка rules.yaml. При ошибке — IdsException
void loadRulesYaml(const std::string& path, std::vector<RuleDefinition>& out);
