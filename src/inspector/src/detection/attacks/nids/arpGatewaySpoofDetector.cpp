#include "detection/attacks/nids/arpGatewaySpoofDetector.hpp"

#include "detection/detectorEmit.hpp"
#include "detection/nids/arpMac.hpp"
#include "parsers/packetParser.hpp"

#include <string>

ArpGatewaySpoofDetector::ArpGatewaySpoofDetector(const BaselineConfig& baseline,
                                                 ReactionManager& reactions)
    : _baseline(baseline), _reactions(reactions) {}

void ArpGatewaySpoofDetector::onPacket(const ParsedPacket& packet, const PacketFrame& frame) {
  const auto* arp = std::get_if<ArpPacketView>(&packet);
  if (!arp || !this->_baseline.gateway_ip || arp->sender_ip != *this->_baseline.gateway_ip) {
    return;
  }

  const uint64_t mac = nids::arp_mac::toU64(arp->sender_mac);
  auto it = this->_knownMacByIp.find(arp->sender_ip);
  if (it == this->_knownMacByIp.end()) {
    this->_knownMacByIp[arp->sender_ip] = mac;
    return;
  }
  if (it->second == mac) {
    return;
  }

  emitDetectionAlert(this->_reactions, "arp_gateway_spoof", "critical",
                       "Gateway IP " + formatIpv4(arp->sender_ip) + " changed MAC to " +
                           macToString(mac),
                       frame);
  it->second = mac;
}
