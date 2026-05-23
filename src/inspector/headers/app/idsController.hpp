#pragma once

#include "app/cliOptions.hpp"
#include "capture/interfaceCatalog.hpp"
#include "core/packetFrame.hpp"
#include "reactions/alert.hpp"

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

class CaptureHub;
class IdsEngine;
class LabPipeServer;
class ReactionManager;
class AlertQueue;

/// Снимок состояния для GUI (захват, счётчик, строка статуса)
struct IdsControllerState {
  bool capturing{false};
  std::uint64_t packet_count{0};
  std::string status_message;
  std::string active_iface;
};

/// Оркестратор захвата, движка детекторов и очереди предупреждений для SDL UI
class IdsController {
 public:
  IdsController();
  ~IdsController();

  /// Загрузка списка интерфейсов и применение опций CLI
  void initialize(const CliOptions& opts);
  /// Список адаптеров Npcap после initialize()
  const std::vector<NetworkInterfaceInfo>& interfaces() const { return this->_interfaces; }

  /// Индекс выбранного в UI адаптера
  void setSelectedInterface(std::size_t index);
  std::size_t selectedInterface() const { return this->_selectedIface; }

  /// Режим детекторов: nids, hips или all
  void setMode(const std::string& mode);
  const std::string& mode() const { return this->_mode; }

  /// Запуск потока захвата и движка
  void startCapture();
  /// Остановка захвата и освобождение hub
  void stopCapture();
  /// Текст в строке состояния GUI
  void setStatusMessage(std::string message);
  bool isCapturing() const { return this->_capturing.load(); }

  /// Копия состояния для отрисовки кадра UI
  IdsControllerState snapshotState() const;
  /// Новые предупреждения с момента прошлого опроса
  std::vector<Alert> pollAlerts();
  /// Строки трассировки пакетов (--trace)
  std::vector<std::string> pollTraceLines();

  bool packetTraceEnabled() const { return this->_opts.packet_trace; }

 private:
  void captureThreadMain();
  void ingestFrame(const PacketFrame& frame);
  void setupEngine();
  void openCaptureHub();
  void startLabPipe();
  void stopLabPipe();

  CliOptions _opts{};
  std::vector<NetworkInterfaceInfo> _interfaces;
  std::size_t _selectedIface{0};
  std::string _mode{"all"};

  std::unique_ptr<CaptureHub> _hub;
  std::unique_ptr<IdsEngine> _engine;
  std::unique_ptr<ReactionManager> _reactions;
  std::unique_ptr<AlertQueue> _alertQueue;
  std::unique_ptr<LabPipeServer> _labPipe;

  std::mutex _engineMutex;
  std::thread _captureThread;
  std::atomic<bool> _capturing{false};
  std::atomic<bool> _stopRequested{false};
  std::atomic<std::uint64_t> _packetCount{0};
  mutable std::mutex _statusMutex;
  std::string _statusMessage{"Готов"};
  std::string _activeIface;
};
