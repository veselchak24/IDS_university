#include "detection/hips/hipsTiming.hpp"

namespace hips {

bool alertCooldownElapsed(std::uint64_t nowUs, std::uint64_t& lastAlertUs) {
  if (lastAlertUs != 0 && nowUs - lastAlertUs < kAlertCooldownUs) {
    return false;
  }
  lastAlertUs = nowUs;
  return true;
}

}  // namespace hips
