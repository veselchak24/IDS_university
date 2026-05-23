#include "detection/attacks/nids/arpDhcpSpoofDetector.hpp"

#include "detection/detectorEmit.hpp"
#include "detection/nids/arpMac.hpp"
#include "parsers/packetParser.hpp"

#include <string>

ArpDhcpSpoofDetector::ArpDhcpSpoofDetector(const BaselineConfig& baseline,
                                         ReactionManager& reactions)
    : _baseline(baseline), _reactions(reactions) {}

void ArpDhcpSpoofDetector::onPacket(const ParsedPacket& packet, const PacketFrame& frame) {
  const auto* arp = std::get_if<ArpPacketView>(&packet);
  if (!arp || !this->_baseline.dhcp_server_ip || arp->sender_ip != *this->_baseline.dhcp_server_ip) {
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

  emitDetectionAlert(this->_reactions, "arp_dhcp_spoof", "critical",
                       "DHCP server IP " + formatIpv4(arp->sender_ip) + " changed MAC to " +
                           macToString(mac),
                       frame);
  it->second = mac;
}
