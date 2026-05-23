#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

struct ArpTableEntry {
  uint32_t ip{};
  uint64_t mac{};
};

bool isZeroMac(uint64_t mac);

/// Чтение ARP-таблицы ОС (или lab-подмены). При сбое — IdsException
std::vector<ArpTableEntry> readOsArpTable();

/// MAC по IP в host byte order. nullopt, если запись не найдена
std::optional<uint64_t> lookupOsArpMac(uint32_t ipBe);
