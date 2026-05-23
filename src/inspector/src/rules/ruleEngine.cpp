#include "rules/ruleEngine.hpp"

#include "parsers/packetParser.hpp"

RuleEngine::RuleEngine(std::vector<RuleDefinition> rules, ReactionManager& reactions)
    : _rules(std::move(rules)), _reactions(reactions) {}

void RuleEngine::evaluateSynRules(const TcpPacketView& tcp, const PacketFrame& frame) {
  if ((tcp.flags & kTcpFlagSyn) == 0 || (tcp.flags & kTcpFlagAck) != 0) {
    return;
  }

  auto& counter = this->_synByDst[tcp.ip.dst];
  constexpr std::uint64_t windowUs = 1'000'000;
  if (counter.startUs == 0 || frame.ts_us - counter.startUs > windowUs) {
    counter = SynCounter{};
    counter.startUs = frame.ts_us;
  }
  ++counter.count;

  for (const auto& rule : this->_rules) {
    if (rule.maxCount == 0) {
      continue;
    }
    if (counter.count < rule.maxCount || counter.alerted) {
      continue;
    }
    counter.alerted = true;

    char dbuf[64]{};
    ipv4ToString(tcp.ip.dst, dbuf, sizeof dbuf);

    Alert alert{};
    alert.ruleId = rule.id;
    alert.severity = rule.severity.empty() ? "medium" : rule.severity;

    std::string message = rule.message.empty() ? "Сработало правило" : rule.message;
    const auto placeholder = message.find("{dst}");
    if (placeholder != std::string::npos) {
      message.replace(placeholder, 5, dbuf);
    }

    alert.message = message;
    alert.ts_us = frame.ts_us;
    alert.capture_iface = frame.capture_iface;
    alert.blockRemoteIp = tcp.ip.src;
    this->_reactions.emit(alert);
  }
}

void RuleEngine::onPacket(const ParsedPacket& packet, const PacketFrame& frame) {
  const auto* tcp = std::get_if<TcpPacketView>(&packet);
  if (!tcp) {
    return;
  }
  evaluateSynRules(*tcp, frame);
}
