#include "rules/ruleParser.hpp"

#include "core/idsException.hpp"

#include <cctype>
#include <fstream>
#include <sstream>

namespace {

std::string trim(const std::string& s) {
  std::size_t b = 0;
  while (b < s.size() && std::isspace(static_cast<unsigned char>(s[b]))) {
    ++b;
  }
  std::size_t e = s.size();
  while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) {
    --e;
  }
  return s.substr(b, e - b);
}

std::string unquote(const std::string& s) {
  if (s.size() >= 2 && s.front() == '"' && s.back() == '"') {
    return s.substr(1, s.size() - 2);
  }
  return s;
}

}  // namespace

void loadRulesYaml(const std::string& path, std::vector<RuleDefinition>& out) {
  std::ifstream in(path);
  if (!in) {
    throw IdsException("Cannot open rules file: " + path);
  }
  RuleDefinition current{};
  bool in_rule = false;
  std::string line;
  while (std::getline(in, line)) {
    const std::string t = trim(line);
    if (t.empty() || t[0] == '#') {
      continue;
    }
    if (t == "-") {
      if (in_rule) {
        out.push_back(current);
      }
      current = {};
      in_rule = true;
      continue;
    }
    if (t.rfind("- id:", 0) == 0) {
      if (in_rule) {
        out.push_back(current);
      }
      current = {};
      in_rule = true;
      current.id = trim(t.substr(5));
      continue;
    }
    if (!in_rule) {
      continue;
    }
    const auto pos = t.find(':');
    if (pos == std::string::npos) {
      continue;
    }
    const std::string key = trim(t.substr(0, pos));
    const std::string value = unquote(trim(t.substr(pos + 1)));
    if (key == "id") {
      current.id = value;
    } else if (key == "maxCount") {
      current.maxCount = static_cast<std::size_t>(std::stoul(value));
    } else if (key == "severity") {
      current.severity = value;
    } else if (key == "message") {
      current.message = value;
    }
  }
  if (in_rule) {
    out.push_back(current);
  }
}
