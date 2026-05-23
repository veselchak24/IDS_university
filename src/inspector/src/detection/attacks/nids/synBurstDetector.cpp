#include "detection/attacks/nids/synBurstDetector.hpp"

#include "detection/detectorEmit.hpp"
#include "parsers/packetParser.hpp"

#include <string>

SynBurstDetector::SynBurstDetector(std::size_t thresholdPerDst, std::uint64_t windowUs,
                                   ReactionManager& reactions)
    : _reactions(reactions), _threshold(thresholdPerDst), _windowUs(windowUs) {}

void SynBurstDetector::onPacket(const ParsedPacket& packet, const PacketFrame& frame) {
  const auto* tcp = std::get_if<TcpPacketView>(&packet);
  if (!tcp) {
    return;
  }
  if ((tcp->flags & kTcpFlagSyn) == 0 || (tcp->flags & kTcpFlagAck) != 0) {
    return;
  }

  auto& w = this->_byDst[tcp->ip.dst];
  if (w.startUs == 0 || frame.ts_us - w.startUs > this->_windowUs) {
    w = Window{};
    w.startUs = frame.ts_us;
  }
  ++w.synCount;

  if (w.synCount < this->_threshold || w.alerted) {
    return;
  }
  w.alerted = true;

  emitDetectionAlert(this->_reactions, "syn_burst", "high",
                     "Всплеск запросов на подключение к dst=" + formatIpv4(tcp->ip.dst) +
                         " count=" + std::to_string(w.synCount) + " src=" + formatIpv4(tcp->ip.src),
                     frame, tcp->ip.src);
}
