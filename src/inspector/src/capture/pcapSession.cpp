#include "capture/pcapSession.hpp"

#include "capture/interfaceCatalog.hpp"
#include "core/idsException.hpp"
#include "core/packetFrame.hpp"

#if defined(_WIN32)
#include <winsock2.h>
#endif
#include <pcap.h>

PcapSession::PcapSession(PcapSession&& other) noexcept : _handle{other._handle} {
  other._handle = nullptr;
}

PcapSession& PcapSession::operator=(PcapSession&& other) noexcept {
  if (this != &other) {
    if (this->_handle) {
      pcap_close(this->_handle);
    }
    this->_handle = other._handle;
    other._handle = nullptr;
  }
  return *this;
}

PcapSession::~PcapSession() {
  if (this->_handle) {
    pcap_close(this->_handle);
  }
}

void PcapSession::openLive(const std::string& device) {
  if (this->_handle) {
    pcap_close(this->_handle);
    this->_handle = nullptr;
  }
  char errbuf[PCAP_ERRBUF_SIZE]{};
  this->_handle = pcap_open_live(device.c_str(), BUFSIZ, 1, 1000, errbuf);
  if (!this->_handle) {
    throw IdsException(errbuf);
  }
}

void PcapSession::openOffline(const std::string& pcapPath) {
  if (this->_handle) {
    pcap_close(this->_handle);
    this->_handle = nullptr;
  }
  char errbuf[PCAP_ERRBUF_SIZE]{};
  this->_handle = pcap_open_offline(pcapPath.c_str(), errbuf);
  if (!this->_handle) {
    throw IdsException(errbuf);
  }
}

void PcapSession::setFilter(const std::string& bpf) {
  if (!this->_handle) {
    throw IdsException("pcap not open");
  }

  bpf_program prog{};
  if (pcap_compile(this->_handle, &prog, bpf.c_str(), 1, PCAP_NETMASK_UNKNOWN) != 0) {
    throw IdsException(pcap_geterr(this->_handle));
  }

  if (pcap_setfilter(this->_handle, &prog) != 0) {
    const std::string msg = pcap_geterr(this->_handle);
    pcap_freecode(&prog);
    throw IdsException(msg);
  }
  pcap_freecode(&prog);
}

void PcapSession::breakLoop() {
  if (this->_handle) {
    pcap_breakloop(this->_handle);
  }
}

void PcapSession::runLoop(const PacketHandler& handler, int packet_count) {
  if (!this->_handle) {
    return;
  }
  struct User {
    const PacketHandler* h{};
  } user{&handler};
  pcap_handler cb = [](u_char* user_ptr, const struct pcap_pkthdr* hdr, const u_char* pkt) {
    auto* u = reinterpret_cast<User*>(user_ptr);
    std::uint64_t ts_us = static_cast<std::uint64_t>(hdr->ts.tv_sec) * 1000000ULL +
                          static_cast<std::uint64_t>(hdr->ts.tv_usec);
    (*u->h)(pkt, hdr->caplen, ts_us);
  };
  pcap_loop(this->_handle, packet_count, cb, reinterpret_cast<u_char*>(&user));
}

int PcapSession::datalink() const {
  if (!this->_handle) {
    return kLinkTypeEthernet;
  }
  return pcap_datalink(this->_handle);
}

std::vector<std::string> PcapSession::listDevices() {
  std::vector<std::string> out;
  const auto ifaces = listInterfaces();
  for (const auto& iface : ifaces) {
    out.push_back(iface.name);
  }
  return out;
}
