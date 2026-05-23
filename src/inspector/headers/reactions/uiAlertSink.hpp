#pragma once

#include "reactions/alert.hpp"
#include "reactions/alertSink.hpp"

#include <deque>
#include <mutex>
#include <vector>

// Потокобезопасная очередь алертов между потоком захвата и SDL UI
class AlertQueue {
 public:
  void push(Alert alert);
  // Забирает все накопленные алерты и очищает очередь (вызывается из UI-потока)
  std::vector<Alert> drain();

 private:
  std::mutex _mutex;
  std::deque<Alert> _alerts;
  static constexpr std::size_t kMaxQueued = 500;
};

// Кладёт Alert в очередь для отображения в GUI (не пишет в консоль сам)
class UiAlertSink final : public IAlertSink {
 public:
  explicit UiAlertSink(AlertQueue& queue);
  void emit(const Alert& alert) override;

 private:
  AlertQueue& _queue;
};
