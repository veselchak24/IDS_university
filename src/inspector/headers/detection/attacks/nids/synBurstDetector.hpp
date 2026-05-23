#pragma once

#include "core/idsEngine.hpp"
#include "reactions/reactionManager.hpp"

#include <cstddef>
#include <cstdint>
#include <unordered_map>

/// NIDS: всплеск запросов на подключение (TCP SYN без ACK) к одному адресату за окно
class SynBurstDetector final : public IDetector {
 public:
  SynBurstDetector(std::size_t thresholdPerDst, std::uint64_t windowUs, ReactionManager& reactions);

  /// Считает запросы на подключение к dst. При превышении порога — алерт syn_burst
  void onPacket(const ParsedPacket& packet, const PacketFrame& frame) override;

 private:
  struct Window {
    std::uint64_t startUs{};
    std::size_t synCount{};
    bool alerted{false};
  };
  ReactionManager& _reactions;
  std::unordered_map<std::uint32_t, Window> _byDst;
  std::size_t _threshold;
  std::uint64_t _windowUs;
};
