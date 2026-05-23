#pragma once

#include "core/idsEngine.hpp"

// Краткая строка на каждый разобранный TCP/ARP (с ограничением частоты в консоль)
class PacketTraceDetector final : public IDetector {
 public:
  void onPacket(const ParsedPacket& packet, const PacketFrame& frame) override;

 private:
  std::uint64_t _windowStartUs{0};
  std::size_t _printedInWindow{0};
  std::size_t _suppressedInWindow{0};
};

void registerPacketTraceDetector(IdsEngine& engine);
