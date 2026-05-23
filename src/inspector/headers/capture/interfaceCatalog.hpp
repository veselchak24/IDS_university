#pragma once

#include <ostream>
#include <string>
#include <vector>

struct NetworkInterfaceInfo {
  std::string name;
  std::string description;
  bool is_loopback{false};
  bool is_up{false};
  std::vector<std::string> addresses;
};

/// Список интерфейсов Npcap. При ошибке — IdsException
std::vector<NetworkInterfaceInfo> listInterfaces();

void printInterfaceList(const std::vector<NetworkInterfaceInfo>& ifaces, std::ostream& os);
