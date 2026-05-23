#pragma once

#include <cstdint>
#include <string>

// Пытается добавить правило inbound block в Windows Firewall (netsh). Нужны права администратора
// ipBe — IPv4 в формате проекта (big-endian). Повторный вызов для того же IP — no-op
bool tryBlockInboundIpv4(uint32_t ipBe, std::string& detailOut);

// Удаляет правила IDS-Block-* , созданные tryBlockInboundIpv4 в этом процессе
void cleanupIdsFirewallRules();
