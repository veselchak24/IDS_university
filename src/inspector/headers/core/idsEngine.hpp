#pragma once

#include "core/packetFrame.hpp"
#include "core/parsedPacket.hpp"
#include "parsers/packetDispatcher.hpp"

#include <memory>
#include <vector>

/// Интерфейс детектора: вызывается на каждый успешно разобранный TCP/ARP-кадр
class IDetector {
 public:
  virtual ~IDetector() = default;
  /// Обработка одного разобранного пакета
  virtual void onPacket(const ParsedPacket& packet, const PacketFrame& frame) = 0;
};

/// Конвейер: разбор кадра → последовательный вызов всех зарегистрированных детекторов
class IdsEngine {
 public:
  /// Добавляет детектор в конец списка (порядок = порядок регистрации)
  void registerDetector(std::unique_ptr<IDetector> detector);
  /// Разбирает кадр и передаёт его всем детекторам
  void process(const PacketFrame& frame);

 private:
  std::vector<std::unique_ptr<IDetector>> _detectors;
  DispatcherStats _stats{};
};
