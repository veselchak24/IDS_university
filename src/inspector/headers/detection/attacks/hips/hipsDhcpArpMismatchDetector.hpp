#pragma once

#include "config/baselineConfig.hpp"
#include "core/idsEngine.hpp"
#include "reactions/reactionManager.hpp"

#include <cstdint>

/// HIPS: MAC DHCP в ARP-кэше ОС не совпадает с baseline
class HipsDhcpArpMismatchDetector final : public IDetector {
 public:
  HipsDhcpArpMismatchDetector(const BaselineConfig& baseline, ReactionManager& reactions);

  /// Сверяет ARP-запись dhcp_server_ip с baseline — алерт hips_dhcp_arp_mismatch
  void onPacket(const ParsedPacket& packet, const PacketFrame& frame) override;

 private:
  BaselineConfig _baseline;
  ReactionManager& _reactions;
  std::uint64_t _lastCheckUs{};
  std::uint64_t _lastAlertUs{};
};
