#include "detection/attacks/nids/rstUnknownIpDetector.hpp"

#include "detection/detectorEmit.hpp"
#include "detection/nids/nidsTiming.hpp"
#include "parsers/packetParser.hpp"

#include <string>

RstUnknownIpDetector::RstUnknownIpDetector(ReactionManager& reactions) : _reactions(reactions) {}

void RstUnknownIpDetector::onPacket(const ParsedPacket& packet, const PacketFrame& frame) {
  const auto* tcp = std::get_if<TcpPacketView>(&packet);
  if (!tcp) {
    return;
  }

  auto& st = this->_bySrc[tcp->ip.src];
  const bool rst = (tcp->flags & kTcpFlagRst) != 0;

  if (!rst) {
    st.sawAny = true;
    st.sawNonRst = true;
    return;
  }

  if (st.sawNonRst) {
    return;
  }

  if (st.sawAny) {
    return;
  }

  st.sawAny = true;
  if (!nids::repeatAlertAllowed(frame.ts_us, st.lastAlertUs)) {
    return;
  }

  emitDetectionAlert(this->_reactions, "rst_unknown_ip", "medium",
                       "First TCP from src is RST src=" + formatIpv4(tcp->ip.src) + " dst=" +
                           formatIpv4(tcp->ip.dst),
                       frame, tcp->ip.src);
}
