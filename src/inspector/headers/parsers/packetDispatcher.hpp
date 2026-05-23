#pragma once

#include "core/packetFrame.hpp"
#include "core/parsedPacket.hpp"

/// Счётчики отброшенных кадров при разборе (для отладки)
struct DispatcherStats {
  std::uint64_t unsupportedLink{};
  std::uint64_t unparsed{};
};

/// По EtherType направляет кадр в TCP- или ARP-парсер. Иначе ParsedPacketNone
ParsedPacket dispatchPacket(const PacketFrame& frame, DispatcherStats& stats);
