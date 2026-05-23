#pragma once

#include "config/baselineConfig.hpp"
#include "core/idsEngine.hpp"
#include "reactions/reactionManager.hpp"

#include <cstdint>
#include <unordered_map>

/// NIDS: смена MAC в ARP для IP DHCP-сервера из baseline
class ArpDhcpSpoofDetector final : public IDetector {
 public:
  ArpDhcpSpoofDetector(const BaselineConfig& baseline, ReactionManager& reactions);

  /// Сравнивает sender MAC DHCP с первым зафиксированным — алерт arp_dhcp_spoof
  void onPacket(const ParsedPacket& packet, const PacketFrame& frame) override;

 private:
  BaselineConfig _baseline;
  ReactionManager& _reactions;
  std::unordered_map<uint32_t, uint64_t> _knownMacByIp;
};
