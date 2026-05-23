#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

struct pcap;

class PcapSession {
 public:
  using PacketHandler = std::function<void(const uint8_t*, std::size_t, std::uint64_t ts_us)>;

  PcapSession() = default;
  PcapSession(const PcapSession&) = delete;
  PcapSession& operator=(const PcapSession&) = delete;
  PcapSession(PcapSession&&) noexcept;
  PcapSession& operator=(PcapSession&&) noexcept;
  ~PcapSession();

  void openLive(const std::string& device);
  void openOffline(const std::string& pcapPath);
  void setFilter(const std::string& bpf);
  void runLoop(const PacketHandler& handler, int packet_count = -1);
  void breakLoop();
  [[nodiscard]] int datalink() const;

  static std::vector<std::string> listDevices();

 private:
  pcap* _handle{nullptr};
};
