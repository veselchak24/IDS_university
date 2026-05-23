#include "detection/attacks/hips/hipsArpTableConflictDetector.hpp"

#include "detection/detectorEmit.hpp"
#include "detection/hips/arpTable.hpp"
#include "detection/hips/hipsTiming.hpp"

#include <string>
#include <unordered_map>
#include <unordered_set>

HipsArpTableConflictDetector::HipsArpTableConflictDetector(ReactionManager& reactions)
    : _reactions(reactions) {}

void HipsArpTableConflictDetector::onPacket(const ParsedPacket& packet, const PacketFrame& frame) {
  (void)packet;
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

  std::unordered_map<uint32_t, std::unordered_set<uint64_t>> macs_by_ip;
  for (const auto& entry : table) {
    if (isZeroMac(entry.mac)) {
      continue;
    }
    macs_by_ip[entry.ip].insert(entry.mac);
  }

  for (const auto& [ip, macs] : macs_by_ip) {
    if (macs.size() < 2) {
      continue;
    }
    if (!hips::alertCooldownElapsed(frame.ts_us, this->_lastAlertUs)) {
      return;
    }

    emitDetectionAlert(this->_reactions, "hips_arp_table_conflict", "high",
                         "Host ARP table: IP " + formatIpv4(ip) + " has multiple MAC entries",
                         frame);
    return;
  }
}
