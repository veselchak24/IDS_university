#include "reactions/uiAlertSink.hpp"

// При переполнении удаляет самый старый алерт
void AlertQueue::push(Alert alert) {
  std::lock_guard lock(this->_mutex);
  if (this->_alerts.size() >= kMaxQueued) {
    this->_alerts.pop_front();
  }
  this->_alerts.push_back(std::move(alert));
}

std::vector<Alert> AlertQueue::drain() {
  std::lock_guard lock(this->_mutex);
  std::vector<Alert> out;
  out.reserve(this->_alerts.size());
  while (!this->_alerts.empty()) {
    out.push_back(std::move(this->_alerts.front()));
    this->_alerts.pop_front();
  }
  return out;
}

UiAlertSink::UiAlertSink(AlertQueue& queue) : _queue(queue) {}

void UiAlertSink::emit(const Alert& alert) {
  this->_queue.push(alert);
}
