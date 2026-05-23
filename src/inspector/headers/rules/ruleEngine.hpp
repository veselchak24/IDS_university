#pragma once

#include "core/idsEngine.hpp"
#include "reactions/reactionManager.hpp"
#include "rules/ruleParser.hpp"

#include <cstddef>
#include <cstdint>
#include <unordered_map>

/// Детектор по правилам из rules.yaml (запросы на подключение к dst, порог maxCount)
class RuleEngine final : public IDetector {
 public:
  RuleEngine(std::vector<RuleDefinition> rules, ReactionManager& reactions);
  void onPacket(const ParsedPacket& packet, const PacketFrame& frame) override;

 private:
  struct SynCounter {
    std::uint64_t startUs{};
    std::size_t count{};
    bool alerted{false};
  };

  void evaluateSynRules(const TcpPacketView& tcp, const PacketFrame& frame);

  std::vector<RuleDefinition> _rules;
  ReactionManager& _reactions;
  std::unordered_map<std::uint32_t, SynCounter> _synByDst;
};
