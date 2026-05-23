#pragma once

#include "capture/interfaceCatalog.hpp"

#include <string>
#include <vector>

struct InterfaceSelectionRequest {
  std::string iface_name;
  std::vector<std::string> iface_names;
  int iface_index{-1};
  bool iface_all{false};
  std::string iface_match;
  bool include_loopback{false};
};

bool globMatch(const std::string& pattern, const std::string& text);
/// Выбор интерфейсов по запросу. При ошибке — IdsException
std::vector<NetworkInterfaceInfo> selectInterfaces(const std::vector<NetworkInterfaceInfo>& catalog,
                                                    const InterfaceSelectionRequest& req);
std::vector<std::string> parseIfaceListArg(const std::string& csv);
