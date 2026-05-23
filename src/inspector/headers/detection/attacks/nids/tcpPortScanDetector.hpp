#pragma once

#include "core/idsEngine.hpp"
#include "reactions/reactionManager.hpp"

#include <cstddef>
#include <cstdint>
#include <unordered_map>
#include <unordered_set>

/// NIDS: много разных TCP-портов назначения с одного src за окно (сканирование)
class TcpPortScanDetector final : public IDetector {
 public:
  TcpPortScanDetector(std::size_t portThreshold, std::uint64_t windowUs, ReactionManager& reactions);

  /// Учитывает запросы на подключение без ACK. При пороге уникальных dport — алерт tcp_port_scan
  void onPacket(const ParsedPacket& packet, const PacketFrame& frame) override;

 private:
  struct Window {
    std::uint64_t startUs{};
    std::unordered_set<std::uint16_t> dports;
    bool alerted{false};
  };
  ReactionManager& _reactions;
  std::unordered_map<std::uint32_t, Window> _bySrc;
  std::size_t _threshold;
  std::uint64_t _windowUs;
};
