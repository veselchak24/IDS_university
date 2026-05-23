#pragma once

#include "app/cliOptions.hpp"
#include "capture/interfaceCatalog.hpp"
#include "capture/interfaceSelector.hpp"

#include <string>
#include <vector>

InterfaceSelectionRequest makeInterfaceRequest(const CliOptions& opts, int uiSelectedIndex = -1);

/// Имена live-инферфейсов по запросу. При ошибке — IdsException
std::vector<std::string> resolveLiveInterfaceNames(const std::vector<NetworkInterfaceInfo>& catalog,
                                                    const InterfaceSelectionRequest& request);
