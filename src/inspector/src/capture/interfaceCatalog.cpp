#include "capture/interfaceCatalog.hpp"

#include "core/idsException.hpp"

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#endif
#include <pcap.h>

#include <iomanip>
#include <ostream>
#include <sstream>

namespace {

std::string format_address(const pcap_addr_t* addr) {
  if (!addr || !addr->addr) {
    return {};
  }
  char host[NI_MAXHOST]{};
  const auto* sa = reinterpret_cast<sockaddr*>(addr->addr);
  if (getnameinfo(sa, sizeof(sockaddr_storage), host, sizeof(host), nullptr, 0, NI_NUMERICHOST) != 0) {
    return {};
  }
  return host;
}

}  // namespace

std::vector<NetworkInterfaceInfo> listInterfaces() {
  std::vector<NetworkInterfaceInfo> out;
  char errbuf[PCAP_ERRBUF_SIZE]{};
  pcap_if_t* devs = nullptr;
  if (pcap_findalldevs(&devs, errbuf) != 0) {
    throw IdsException(errbuf);
  }
  for (pcap_if_t* d = devs; d != nullptr; d = d->next) {
    NetworkInterfaceInfo info{};
    if (d->name) {
      info.name = d->name;
    }
    if (d->description) {
      info.description = d->description;
    }
    info.is_loopback = (d->flags & PCAP_IF_LOOPBACK) != 0;
    info.is_up = (d->flags & PCAP_IF_UP) != 0;
    for (pcap_addr_t* a = d->addresses; a != nullptr; a = a->next) {
      const std::string ip = format_address(a);
      if (!ip.empty()) {
        info.addresses.push_back(ip);
      }
    }
    out.push_back(std::move(info));
  }
  pcap_freealldevs(devs);
  return out;
}

void printInterfaceList(const std::vector<NetworkInterfaceInfo>& ifaces, std::ostream& os) {
  os << std::left << std::setw(4) << "idx" << std::setw(34) << "name" << std::setw(26)
     << "description" << "addresses\n";
  for (std::size_t i = 0; i < ifaces.size(); ++i) {
    const auto& iface = ifaces[i];
    std::ostringstream addr_stream;
    for (std::size_t j = 0; j < iface.addresses.size(); ++j) {
      if (j > 0) {
        addr_stream << ", ";
      }
      addr_stream << iface.addresses[j];
    }
    os << std::setw(4) << i << std::setw(34) << iface.name.substr(0, 33) << std::setw(26)
       << iface.description.substr(0, 25) << addr_stream.str() << "\n";
  }
}
