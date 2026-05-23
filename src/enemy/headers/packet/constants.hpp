#pragma once

#include <cstdint>

namespace enemy::packet {

// Широковещательный MAC (все 0xFF) — типичный dst для lab-ARP/TCP
inline constexpr std::uint8_t kBroadcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};

// Локально администрируемые MAC (первый октет 0x02) — не конфликтуют с реальными OUI
// kFakeMac / kFakeMac2 — разные «атакующие» станции в ARP-сценариях
inline constexpr std::uint8_t kFakeMac[6] = {0x02, 0x00, 0x00, 0xDE, 0xAD, 0x01};
inline constexpr std::uint8_t kFakeMac2[6] = {0x02, 0x00, 0x00, 0xBE, 0xEF, 0x02};

// ARP opcode (RFC 826): 1=request, 2=reply — поле op в build_arp_frame
inline constexpr std::uint16_t kArpReply = 2;

// Сдвиг lab-time в IDS (> окна детекторов 1 с) — новое окно для повторного «Запуск»
inline constexpr std::uint64_t kLabWindowAdvanceUs = 2'000'000;

}  // namespace enemy::packet
