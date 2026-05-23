#include "detection/hips/arpTable.hpp"

#include "core/idsException.hpp"
#include "lab/arpTableLab.hpp"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <iphlpapi.h>
#endif

#include <optional>
#include <vector>

bool isZeroMac(uint64_t mac) {
  return mac == 0;
}

std::vector<ArpTableEntry> readOsArpTable() {
  std::vector<ArpTableEntry> out;
  if (idsLabTryReadTable(out)) {
    return out;
  }

#if defined(_WIN32)
  ULONG size = 0;
  if (GetIpNetTable(nullptr, &size, FALSE) != ERROR_INSUFFICIENT_BUFFER) {
    throw IdsException("GetIpNetTable size query failed");
  }

  std::vector<unsigned char> buffer(size);
  auto* table = reinterpret_cast<PMIB_IPNETTABLE>(buffer.data());
  if (GetIpNetTable(table, &size, FALSE) != NO_ERROR) {
    throw IdsException("GetIpNetTable failed");
  }

  for (DWORD i = 0; i < table->dwNumEntries; ++i) {
    const auto& row = table->table[i];
    if (row.dwType == MIB_IPNET_TYPE_INVALID) {
      continue;
    }

    bool mac_zero = true;
    for (int b = 0; b < 6; ++b) {
      if (row.bPhysAddr[b] != 0) {
        mac_zero = false;
        break;
      }
    }
    if (mac_zero) {
      continue;
    }

    ArpTableEntry entry{};
    const ULONG a = row.dwAddr;
    entry.ip = (static_cast<uint32_t>(a & 0xFF) << 24) |
               (static_cast<uint32_t>((a >> 8) & 0xFF) << 16) |
               (static_cast<uint32_t>((a >> 16) & 0xFF) << 8) |
               static_cast<uint32_t>((a >> 24) & 0xFF);

    uint64_t mac = 0;
    for (int b = 0; b < 6; ++b) {
      mac = (mac << 8) | row.bPhysAddr[b];
    }
    entry.mac = mac;
    out.push_back(entry);
  }
  return out;
#else
  throw IdsException("OS ARP table reader is only implemented for Windows");
#endif
}

std::optional<uint64_t> lookupOsArpMac(uint32_t ipBe) {
  const auto table = readOsArpTable();
  for (const auto& entry : table) {
    if (entry.ip == ipBe) {
      return entry.mac;
    }
  }
  return std::nullopt;
}
