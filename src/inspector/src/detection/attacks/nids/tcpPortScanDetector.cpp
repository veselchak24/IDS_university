#include "detection/attacks/nids/tcpPortScanDetector.hpp"

#include "detection/detectorEmit.hpp"
#include "parsers/packetParser.hpp"

#include <string>

TcpPortScanDetector::TcpPortScanDetector(std::size_t portThreshold, std::uint64_t windowUs,
                                         ReactionManager& reactions)
    : _reactions(reactions), _threshold(portThreshold), _windowUs(windowUs) {}

void TcpPortScanDetector::onPacket(const ParsedPacket& packet, const PacketFrame& frame) {
  const auto* tcp = std::get_if<TcpPacketView>(&packet);
  if (!tcp) {
    return;
  }
  if ((tcp->flags & kTcpFlagSyn) == 0 || (tcp->flags & kTcpFlagAck) != 0) {
    return;
  }

  auto& w = this->_bySrc[tcp->ip.src];
  if (w.startUs == 0 || frame.ts_us - w.startUs > this->_windowUs) {
    w = Window{};
    w.startUs = frame.ts_us;
  }
  w.dports.insert(tcp->dport);

  if (w.dports.size() < this->_threshold || w.alerted) {
    return;
  }
  w.alerted = true;

  emitDetectionAlert(this->_reactions, "tcp_port_scan", "high",
                       "Possible port scan from src=" + formatIpv4(tcp->ip.src) +
                           " unique_dports=" + std::to_string(w.dports.size()),
                       frame, tcp->ip.src);
}
