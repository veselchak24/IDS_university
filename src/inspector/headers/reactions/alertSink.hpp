#pragma once

#include "reactions/alert.hpp"

#include <memory>
#include <string>
#include <vector>

/// Получатель предупреждения: только вывод/запись, не вмешательство в сеть
class IAlertSink {
 public:
  virtual ~IAlertSink() = default;
  /// Вывод или запись одного предупреждения
  virtual void emit(const Alert& alert) = 0;
};

/// Печать предупреждений в stdout
class ConsoleAlertSink : public IAlertSink {
 public:
  void emit(const Alert& alert) override;
};

/// Дозапись предупреждений в текстовый файл (--log)
class FileAlertSink : public IAlertSink {
 public:
  explicit FileAlertSink(std::string path);
  void emit(const Alert& alert) override;

 private:
  std::string _path;
};

/// Собирает набор sink: консоль. Опционально файл журнала и BlockAlertSink (--block)
std::vector<std::unique_ptr<IAlertSink>> buildAlertSinks(const std::string& log_path,
                                                           bool block_traffic);
