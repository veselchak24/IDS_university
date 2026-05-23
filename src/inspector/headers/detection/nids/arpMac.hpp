#pragma once

#include <cstdint>

namespace nids::arp_mac {

/// Упаковывает 6 байт MAC в uint64_t для сравнения в map
uint64_t toU64(const uint8_t mac[6]);

}  // namespace nids::arp_mac
