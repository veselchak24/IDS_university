#pragma once

#include "core/packetFrame.hpp"
#include "reactions/reactionManager.hpp"

#include <cstdint>
#include <string>

/// Строковое представление IPv4 (network byte order) для текста алерта
std::string formatIpv4(std::uint32_t addrBe);

/// Формирует и отправляет алерт детектора в ReactionManager
/// @param blockRemoteIp IPv4 для inbound-блокировки. 0 — не блокировать
void emitDetectionAlert(ReactionManager& reactions, const std::string& ruleId,
                          const std::string& severity, const std::string& message,
                          const PacketFrame& frame, std::uint32_t blockRemoteIp = 0);
