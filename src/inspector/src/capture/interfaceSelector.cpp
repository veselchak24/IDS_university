#include "capture/interfaceSelector.hpp"

#include "core/idsException.hpp"

#include <sstream>

bool globMatch(const std::string& pattern, const std::string& text) {
  std::size_t p = 0;
  std::size_t t = 0;
  std::size_t star_p = std::string::npos;
  std::size_t star_t = 0;
  while (t < text.size()) {
    if (p < pattern.size() && (pattern[p] == text[t] || pattern[p] == '?')) {
      ++p;
      ++t;
      continue;
    }
    if (p < pattern.size() && pattern[p] == '*') {
      star_p = p++;
      star_t = t;
      continue;
    }
    if (star_p != std::string::npos) {
      p = star_p + 1;
      t = ++star_t;
      continue;
    }
    return false;
  }
  while (p < pattern.size() && pattern[p] == '*') {
    ++p;
  }
  return p == pattern.size();
}

static bool matchesIface(const NetworkInterfaceInfo& info, const std::string& pattern) {
  return globMatch(pattern, info.name) || globMatch(pattern, info.description);
}

std::vector<NetworkInterfaceInfo> selectInterfaces(const std::vector<NetworkInterfaceInfo>& catalog,
                                                    const InterfaceSelectionRequest& req) {
  std::vector<NetworkInterfaceInfo> selected;

  auto accept = [&](const NetworkInterfaceInfo& info) {
    if (!req.include_loopback && info.is_loopback) {
      return;
    }
    selected.push_back(info);
  };

  if (!req.iface_name.empty()) {
    for (const auto& info : catalog) {
      if (info.name == req.iface_name) {
        selected.push_back(info);
        break;
      }
    }
    if (selected.empty()) {
      throw IdsException("Interface not found: " + req.iface_name);
    }
    return selected;
  }

  if (req.iface_index >= 0) {
    if (static_cast<std::size_t>(req.iface_index) >= catalog.size()) {
      throw IdsException("Interface index out of range");
    }
    selected.push_back(catalog[static_cast<std::size_t>(req.iface_index)]);
    return selected;
  }

  if (!req.iface_names.empty()) {
    for (const auto& name : req.iface_names) {
      bool found = false;
      for (const auto& info : catalog) {
        if (info.name == name) {
          accept(info);
          found = true;
          break;
        }
      }
      if (!found) {
        throw IdsException("Interface not found: " + name);
      }
    }
    return selected;
  }

  if (req.iface_all) {
    for (const auto& info : catalog) {
      accept(info);
    }
    if (selected.empty()) {
      throw IdsException("No interfaces matched --iface-all");
    }
    return selected;
  }

  if (!req.iface_match.empty()) {
    for (const auto& info : catalog) {
      if (matchesIface(info, req.iface_match)) {
        accept(info);
      }
    }
    if (selected.empty()) {
      throw IdsException("No interfaces matched pattern: " + req.iface_match);
    }
    return selected;
  }

  if (!catalog.empty()) {
    accept(catalog.front());
  }
  return selected;
}

static std::vector<std::string> splitCsv(const std::string& csv) {
  std::vector<std::string> parts;
  std::stringstream ss(csv);
  std::string item;
  while (std::getline(ss, item, ',')) {
    if (!item.empty()) {
      parts.push_back(item);
    }
  }
  return parts;
}

std::vector<std::string> parseIfaceListArg(const std::string& csv) {
  return splitCsv(csv);
}
