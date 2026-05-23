#pragma once

#include "core/idsEngine.hpp"
#include "reactions/reactionManager.hpp"

#include <cstdint>

/// HIPS: в ARP-кэше ОС у одного IP несколько MAC
class HipsArpTableConflictDetector final : public IDetector {
 public:
  explicit HipsArpTableConflictDetector(ReactionManager& reactions);

  /// Периодически опрашивает ARP-таблицу. При конфликте — алерт hips_arp_table_conflict
  void onPacket(const ParsedPacket& packet, const PacketFrame& frame) override;

 private:
  ReactionManager& _reactions;
  std::uint64_t _lastCheckUs{};
  std::uint64_t _lastAlertUs{};
};
