#include "detection/attacks/nids/arpIpMacConflictDetector.hpp"

#include "detection/detectorEmit.hpp"
#include "detection/nids/arpMac.hpp"
#include "parsers/packetParser.hpp"

#include <string>

ArpIpMacConflictDetector::ArpIpMacConflictDetector(ReactionManager& reactions)
    : _reactions(reactions) {}

void ArpIpMacConflictDetector::onPacket(const ParsedPacket& packet, const PacketFrame& frame) {
  const auto* arp = std::get_if<ArpPacketView>(&packet);
  if (!arp) {
    return;
  }

  const uint64_t mac = nids::arp_mac::toU64(arp->sender_mac);
  auto it = this->_ipToMac.find(arp->sender_ip);
  if (it == this->_ipToMac.end()) {
    this->_ipToMac[arp->sender_ip] = mac;
    return;
  }
  if (it->second == mac) {
    return;
  }

  emitDetectionAlert(this->_reactions, "arp_ip_mac_conflict", "high",
                     "IP " + formatIpv4(arp->sender_ip) + " seen with multiple MAC addresses",
                     frame);
  it->second = mac;
}
