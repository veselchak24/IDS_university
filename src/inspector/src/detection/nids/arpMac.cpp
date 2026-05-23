#include "detection/nids/arpMac.hpp"

namespace nids::arp_mac {

uint64_t toU64(const uint8_t mac[6]) {
  uint64_t out = 0;
  for (int i = 0; i < 6; ++i) {
    out = (out << 8) | mac[i];
  }
  return out;
}

}  // namespace nids::arp_mac
