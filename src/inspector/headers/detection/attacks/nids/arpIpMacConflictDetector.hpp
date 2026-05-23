#pragma once

#include "core/idsEngine.hpp"
#include "reactions/reactionManager.hpp"

#include <cstdint>
#include <unordered_map>

/// NIDS: один IP в ARP-трафике объявлен с разными MAC отправителя
class ArpIpMacConflictDetector final : public IDetector {
 public:
  explicit ArpIpMacConflictDetector(ReactionManager& reactions);

  /// При смене sender MAC для уже известного IP — алерт arp_ip_mac_conflict
  void onPacket(const ParsedPacket& packet, const PacketFrame& frame) override;

 private:
  ReactionManager& _reactions;
  std::unordered_map<uint32_t, uint64_t> _ipToMac;
};
