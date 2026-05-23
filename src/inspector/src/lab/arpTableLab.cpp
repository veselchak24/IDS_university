#include "lab/arpTableLab.hpp"

#include <optional>

namespace {

std::optional<std::vector<ArpTableEntry>> g_lab_arp;

}  // namespace

void idsLabSetArpTable(std::vector<ArpTableEntry> entries) {
  g_lab_arp = std::move(entries);
}

void idsLabClearArpTable() { g_lab_arp.reset(); }

bool idsLabArpTableActive() { return g_lab_arp.has_value(); }

bool idsLabTryReadTable(std::vector<ArpTableEntry>& out) {
  if (!g_lab_arp) {
    return false;
  }
  out = *g_lab_arp;
  return true;
}
