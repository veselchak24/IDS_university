#pragma once

#include <cstdint>

namespace nids {

constexpr std::uint64_t kRepeatAlertCooldownUs = 2'000'000;

/// Проверяет, прошёл ли cooldown с прошлого алерта. При успехе обновляет lastAlertUs
bool repeatAlertAllowed(std::uint64_t nowUs, std::uint64_t& lastAlertUs);

}  // namespace nids
