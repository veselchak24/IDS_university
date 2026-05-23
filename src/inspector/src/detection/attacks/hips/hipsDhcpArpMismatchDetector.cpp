#include "detection/attacks/hips/hipsDhcpArpMismatchDetector.hpp"

#include "detection/detectorEmit.hpp"
#include "detection/hips/arpTable.hpp"
#include "detection/hips/hipsTiming.hpp"
#include "parsers/packetParser.hpp"

HipsDhcpArpMismatchDetector::HipsDhcpArpMismatchDetector(const BaselineConfig& baseline,
                                                       ReactionManager& reactions)
    : _baseline(baseline), _reactions(reactions) {}

void HipsDhcpArpMismatchDetector::onPacket(const ParsedPacket& packet, const PacketFrame& frame) {
  (void)packet;
  if (!this->_baseline.dhcp_server_ip || !this->_baseline.dhcp_server_mac) {
    return;
  }
  if (frame.ts_us - this->_lastCheckUs < hips::kOsTableCheckIntervalUs) {
    return;
  }
  this->_lastCheckUs = frame.ts_us;

  std::vector<ArpTableEntry> table;
  try {
    table = readOsArpTable();
  } catch (...) {
    return;
  }

  for (const auto& entry : table) {
    if (entry.ip != *this->_baseline.dhcp_server_ip) {
      continue;
    }
    if (isZeroMac(entry.mac)) {
      continue;
    }
    if (entry.mac == *this->_baseline.dhcp_server_mac) {
      return;
    }
    if (!hips::alertCooldownElapsed(frame.ts_us, _lastAlertUs)) {
      return;
    }

    emitDetectionAlert(this->_reactions, "hips_dhcp_arp_mismatch", "high",
                         "DHCP/gateway MAC in ARP table differs from baseline", frame);
    return;
  }
}
