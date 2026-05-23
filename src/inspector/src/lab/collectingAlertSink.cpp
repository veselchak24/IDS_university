#include "lab/collectingAlertSink.hpp"

void CollectingAlertSink::emit(const Alert& alert) { this->_alerts.push_back(alert); }

std::vector<Alert> CollectingAlertSink::drain() {
  std::vector<Alert> out;
  out.swap(this->_alerts);
  return out;
}
