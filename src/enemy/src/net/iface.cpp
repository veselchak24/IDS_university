#define WIN32_LEAN_AND_MEAN
#include "net/iface.hpp"

#include "core/logging.hpp"
#include "net/ipv4.hpp"

#include <pcap.h>

#include <winsock2.h>
#include <ws2tcpip.h>

#include <cstring>
#include <iomanip>
#include <string>
#include <vector>

namespace {

bool is_loopback_name(const char* name, const char* desc) {
  if (name && std::strstr(name, "Loopback") != nullptr) {
    return true;
  }
  return desc && std::strstr(desc, "loopback") != nullptr;
}

bool is_skip_iface_desc(const char* desc) {
  if (!desc) {
    return false;
  }
  const char* skip[] = {"WAN Miniport", "Bluetooth", "Teredo", "6to4", "isatap"};
  for (const char* token : skip) {
    if (std::strstr(desc, token) != nullptr) {
      return true;
    }
  }
  return false;
}

int iface_priority(const char* desc) {
  if (!desc) {
    return 0;
  }
  if (std::strstr(desc, "Ethernet") != nullptr || std::strstr(desc, "Realtek") != nullptr ||
      std::strstr(desc, "GbE") != nullptr) {
    return 3;
  }
  if (std::strstr(desc, "Wi-Fi") != nullptr || std::strstr(desc, "Wireless") != nullptr) {
    return 2;
  }
  return 1;
}

std::string first_ipv4_on_iface(pcap_if_t* dev) {
  for (pcap_addr_t* a = dev->addresses; a != nullptr; a = a->next) {
    if (!a->addr) {
      continue;
    }
    const auto* sa = reinterpret_cast<sockaddr*>(a->addr);
    if (sa->sa_family != AF_INET) {
      continue;
    }
    const auto* in = reinterpret_cast<sockaddr_in*>(a->addr);
    char buf[INET_ADDRSTRLEN]{};
    if (InetNtopA(AF_INET, const_cast<IN_ADDR*>(&in->sin_addr), buf, sizeof(buf)) == nullptr) {
      continue;
    }
    return buf;
  }
  return {};
}

std::string auto_pick_iface() {
  pcap_if_t* all = nullptr;
  char errbuf[PCAP_ERRBUF_SIZE]{};
  if (pcap_findalldevs(&all, errbuf) != 0) {
    return {};
  }
  std::string picked;
  int best_pri = -1;
  int idx = 0;
  for (pcap_if_t* d = all; d != nullptr; d = d->next, ++idx) {
    if (!d->name || is_loopback_name(d->name, d->description)) {
      continue;
    }
    if ((d->flags & PCAP_IF_UP) == 0 || is_skip_iface_desc(d->description)) {
      continue;
    }
    const int pri = iface_priority(d->description);
    if (pri > best_pri) {
      best_pri = pri;
      picked = d->name;
    }
  }
  pcap_freealldevs(all);
  return picked;
}

std::string iface_name_by_index(int index) {
  pcap_if_t* all = nullptr;
  char errbuf[PCAP_ERRBUF_SIZE]{};
  if (pcap_findalldevs(&all, errbuf) != 0) {
    return {};
  }
  std::string name;
  int idx = 0;
  for (pcap_if_t* d = all; d != nullptr; d = d->next, ++idx) {
    if (idx == index && d->name) {
      name = d->name;
      break;
    }
  }
  pcap_freealldevs(all);
  return name;
}

}  // namespace

std::vector<EnemyIface> enemy_list_interfaces() {
  std::vector<EnemyIface> out;
  pcap_if_t* all = nullptr;
  char errbuf[PCAP_ERRBUF_SIZE]{};
  if (pcap_findalldevs(&all, errbuf) != 0) {
    return out;
  }
  int idx = 0;
  for (pcap_if_t* d = all; d != nullptr; d = d->next, ++idx) {
    EnemyIface row{};
    row.index = idx;
    if (d->name) {
      row.name = d->name;
    }
    if (d->description) {
      row.description = d->description;
    }
    out.push_back(std::move(row));
  }
  pcap_freealldevs(all);
  return out;
}

void enemy_print_interfaces(std::ostream& out) {
  out << std::left << "№    имя                              описание\n";
  for (const auto& row : enemy_list_interfaces()) {
    out << std::setw(4) << row.index << " " << std::setw(33) << row.name.substr(0, 33) << " "
        << row.description.substr(0, 80) << "\n";
  }
}

std::string resolve_iface(const EnemyOptions& opts, bool allow_auto) {
  if (!opts.iface.empty()) {
    return opts.iface;
  }
  if (opts.iface_index >= 0) {
    return iface_name_by_index(opts.iface_index);
  }
  if (allow_auto) {
    return auto_pick_iface();
  }
  return {};
}

void fill_target_defaults(EnemyOptions& opts) {
  if (opts.target.empty()) {
    opts.target = "192.168.1.1";
  }
  if (opts.gateway_ip.empty()) {
    opts.gateway_ip = opts.target;
  }
}

void apply_network_defaults(EnemyOptions& opts, const std::string& iface_name) {
  pcap_if_t* all = nullptr;
  char errbuf[PCAP_ERRBUF_SIZE]{};
  if (pcap_findalldevs(&all, errbuf) != 0) {
    fill_target_defaults(opts);
    return;
  }
  for (pcap_if_t* d = all; d != nullptr; d = d->next) {
    if (!d->name || iface_name != d->name) {
      continue;
    }
    const std::string host_ip = first_ipv4_on_iface(d);
    if (host_ip.empty()) {
      break;
    }
    if (!opts.target_set) {
      const std::string gw = guess_gateway_from_host_ip(host_ip);
      opts.target = gw.empty() ? host_ip : gw;
    }
    if (!opts.gateway_set) {
      opts.gateway_ip = guess_gateway_from_host_ip(host_ip);
      if (opts.gateway_ip.empty()) {
        opts.gateway_ip = opts.target;
      }
    }
    enemy_log() << "Сеть адаптера: host=" << host_ip << " target/gateway=" << opts.target << '\n';
    break;
  }
  pcap_freealldevs(all);
  fill_target_defaults(opts);
}

void log_selected_iface(const std::string& iface) {
  enemy_log() << "Интерфейс: " << iface;
  pcap_if_t* all = nullptr;
  char errbuf[PCAP_ERRBUF_SIZE]{};
  if (pcap_findalldevs(&all, errbuf) == 0) {
    for (pcap_if_t* d = all; d != nullptr; d = d->next) {
      if (d->name && iface == d->name && d->description) {
        enemy_log() << " (" << d->description << ")";
        break;
      }
    }
    pcap_freealldevs(all);
  }
  enemy_log() << '\n';
}
