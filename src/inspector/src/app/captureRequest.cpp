#include "app/captureRequest.hpp"

#include "core/idsException.hpp"

InterfaceSelectionRequest makeInterfaceRequest(const CliOptions& opts, const int uiSelectedIndex) {
  InterfaceSelectionRequest request{};
  request.iface_name = opts.iface;
  request.iface_names = opts.ifaces;
  request.iface_index = opts.iface_index;
  request.iface_all = opts.iface_all;
  request.iface_match = opts.iface_match;
  request.include_loopback = opts.include_loopback;

  if (request.iface_name.empty() && request.iface_names.empty() && !request.iface_all &&
      request.iface_match.empty() && request.iface_index < 0 && uiSelectedIndex >= 0) {
    request.iface_index = uiSelectedIndex;
  }
  return request;
}

std::vector<std::string> resolveLiveInterfaceNames(
    const std::vector<NetworkInterfaceInfo>& catalog,
    const InterfaceSelectionRequest& request) {
  const auto selected = selectInterfaces(catalog, request);
  if (selected.empty()) {
    throw IdsException("No interfaces selected");
  }
  std::vector<std::string> names;
  names.reserve(selected.size());
  for (const auto& iface : selected) {
    names.push_back(iface.name);
  }
  return names;
}
