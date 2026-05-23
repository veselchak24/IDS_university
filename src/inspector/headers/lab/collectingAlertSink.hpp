#pragma once

#include "reactions/alertSink.hpp"

#include <vector>

class CollectingAlertSink : public IAlertSink {
 public:
  void emit(const Alert& alert) override;
  std::vector<Alert> drain();

 private:
  std::vector<Alert> _alerts;
};
