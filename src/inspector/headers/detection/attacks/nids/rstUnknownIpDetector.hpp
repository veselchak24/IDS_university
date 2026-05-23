#pragma once

#include "core/idsEngine.hpp"
#include "reactions/reactionManager.hpp"

#include <cstdint>
#include <unordered_map>

/// NIDS: первый TCP-кадр от src — только RST (подозрительный/поддельный источник)
class RstUnknownIpDetector final : public IDetector {
 public:
  explicit RstUnknownIpDetector(ReactionManager& reactions);

  /// Алерт rst_unknown_ip, если первый TCP от src — RST и ранее не было non-RST
  void onPacket(const ParsedPacket& packet, const PacketFrame& frame) override;

 private:
  struct SrcState {
    bool sawAny{false};
    bool sawNonRst{false};
    std::uint64_t lastAlertUs{};
  };

  ReactionManager& _reactions;
  std::unordered_map<std::uint32_t, SrcState> _bySrc;
};
