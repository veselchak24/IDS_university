#pragma once

#include "reactions/alert.hpp"
#include "reactions/alertSink.hpp"

#include <memory>
#include <vector>

/// Маршрутизатор предупреждений: рассылает Alert во все зарегистрированные sink
class ReactionManager {
 public:
  /// Регистрирует получатель (консоль, файл, UI, block)
  void addSink(std::unique_ptr<IAlertSink> sink);
  /// Рассылает предупреждение во все sink
  void emit(const Alert& alert) const;

 private:
  std::vector<std::unique_ptr<IAlertSink>> _sinks;
};
