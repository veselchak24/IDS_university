#pragma once

#include <cstdint>

namespace hips {

constexpr std::uint64_t kOsTableCheckIntervalUs = 5'000'000;
constexpr std::uint64_t kAlertCooldownUs = 60'000'000;

/// Проверяет cooldown HIPS-алерта. При успехе обновляет lastAlertUs
bool alertCooldownElapsed(std::uint64_t nowUs, std::uint64_t& lastAlertUs);

}  // namespace hips
