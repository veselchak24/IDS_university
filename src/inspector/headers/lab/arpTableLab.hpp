#pragma once

#include "detection/hips/arpTable.hpp"

#include <optional>
#include <vector>

// Подмена readOsArpTable() для локальной проверки HIPS без изменения кэша ОС
void idsLabSetArpTable(std::vector<ArpTableEntry> entries);
void idsLabClearArpTable();
bool idsLabArpTableActive();
bool idsLabTryReadTable(std::vector<ArpTableEntry>& out);
