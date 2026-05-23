#include "detection/nids/nidsTiming.hpp"

namespace nids {

bool repeatAlertAllowed(const std::uint64_t nowUs, std::uint64_t& lastAlertUs) {
  if (lastAlertUs != 0 && nowUs - lastAlertUs < kRepeatAlertCooldownUs) {
    return false;
  }
  lastAlertUs = nowUs;
  return true;
}

}  // namespace nids
