#include "app/idsController.hpp"

#include "app/captureRequest.hpp"
#include "app/idsSetup.hpp"
#include "capture/captureHub.hpp"
#include "config/baselineConfig.hpp"
#include "core/idsEngine.hpp"
#include "core/idsException.hpp"
#include "core/packetFrame.hpp"
#include "detection/packetTraceLog.hpp"
#include "lab/arpTableLab.hpp"
#include "lab/labPipeServer.hpp"
#include "reactions/alertSink.hpp"
#include "reactions/reactionManager.hpp"
#include "reactions/trafficBlocker.hpp"
#include "reactions/uiAlertSink.hpp"

#include <iostream>

IdsController::IdsController() = default;

IdsController::~IdsController() {
  stopCapture();
}

void IdsController::initialize(const CliOptions& opts) {
  this->_opts = opts;
  this->_mode = opts.mode;

  this->_interfaces = listInterfaces();
  if (this->_interfaces.empty()) {
    throw IdsException("Интерфейсы захвата Npcap не найдены");
  }

  for (std::size_t i = 0; i < this->_interfaces.size(); ++i) {
    if (this->_interfaces[i].is_loopback) {
      this->_selectedIface = i;
      break;
    }
  }
  if (opts.iface_index >= 0) {
    this->_selectedIface = static_cast<std::size_t>(opts.iface_index);
  } else if (!opts.iface.empty()) {
    for (std::size_t i = 0; i < this->_interfaces.size(); ++i) {
      if (this->_interfaces[i].name == opts.iface) {
        this->_selectedIface = i;
        break;
      }
    }
  }
  if (this->_selectedIface >= this->_interfaces.size()) {
    this->_selectedIface = 0;
  }

  {
    std::lock_guard lock(this->_statusMutex);
    this->_statusMessage = "Инициализировано";
  }
}

void IdsController::setSelectedInterface(std::size_t index) {
  if (index < this->_interfaces.size()) {
    this->_selectedIface = index;
  }
}

void IdsController::setMode(const std::string& mode) {
  this->_mode = mode;
}

void IdsController::setStatusMessage(std::string message) {
  std::lock_guard lock(this->_statusMutex);
  this->_statusMessage = std::move(message);
}

void IdsController::setupEngine() {
  this->_engine = std::make_unique<IdsEngine>();
  this->_reactions = std::make_unique<ReactionManager>();
  this->_alertQueue = std::make_unique<AlertQueue>();
  this->_reactions->addSink(std::make_unique<UiAlertSink>(*this->_alertQueue));
  for (auto& sink : buildAlertSinks(this->_opts.log_path, this->_opts.block_traffic)) {
    this->_reactions->addSink(std::move(sink));
  }

  BaselineConfig baseline{};
  try {
    const std::string baseline_info = loadBaselineFromOptions(this->_opts, baseline);
    if (!baseline_info.empty()) {
      std::cerr << baseline_info << "\n";
    }
  } catch (const std::exception& e) {
    throw IdsException(std::string("Baseline: ") + e.what());
  }

  CliOptions runtime_opts = this->_opts;
  runtime_opts.mode = this->_mode;

  registerOptionalDetectors(*this->_engine, runtime_opts);

  if (this->_mode == "nids" || this->_mode == "all") {
    registerNidsDetectors(*this->_engine, runtime_opts, baseline, *this->_reactions);
  }
  if (this->_mode == "hips" || this->_mode == "all") {
    registerHipsDetectors(*this->_engine, runtime_opts, baseline, *this->_reactions);
  }

  registerRulesEngine(*this->_engine, runtime_opts, *this->_reactions);
}

void IdsController::openCaptureHub() {
  this->_hub = std::make_unique<CaptureHub>();
  if (!this->_opts.read_file.empty()) {
    this->_activeIface = this->_opts.read_file;
    this->_hub->openOffline(this->_opts.read_file, this->_opts.bpf);
    return;
  }

  const auto request =
      makeInterfaceRequest(this->_opts, static_cast<int>(this->_selectedIface));
  const auto names = resolveLiveInterfaceNames(this->_interfaces, request);
  if (names.size() == 1) {
    this->_activeIface = names.front();
  } else {
    this->_activeIface = std::to_string(names.size()) + " interfaces";
  }
  this->_hub->openLive(names, this->_opts.bpf);
}

void IdsController::startCapture() {
  if (this->_capturing.load()) {
    throw IdsException("Захват уже выполняется");
  }
  try {
    setupEngine();
    openCaptureHub();
  } catch (...) {
    this->_engine.reset();
    this->_reactions.reset();
    this->_alertQueue.reset();
    this->_hub.reset();
    throw;
  }

  startLabPipe();
  this->_stopRequested.store(false);
  this->_packetCount.store(0);
  this->_capturing.store(true);
  {
    std::lock_guard lock(this->_statusMutex);
    this->_statusMessage = "Захват Npcap + приём кадров от ids_enemy";
  }
  this->_captureThread = std::thread([this] { captureThreadMain(); });
}

void IdsController::stopCapture() {
  if (!this->_capturing.load()) {
    return;
  }
  const bool cleanup_block = this->_opts.block_traffic && this->_opts.block_cleanup_on_exit;
  this->_stopRequested.store(true);
  if (this->_hub) {
    this->_hub->requestStop();
  }
  if (this->_captureThread.joinable()) {
    this->_captureThread.join();
  }
  stopLabPipe();
  this->_capturing.store(false);
  this->_hub.reset();
  this->_engine.reset();
  this->_reactions.reset();
  if (cleanup_block) {
    cleanupIdsFirewallRules();
  }
  {
    std::lock_guard lock(this->_statusMutex);
    this->_statusMessage = "Остановлено";
  }
}

void IdsController::ingestFrame(const PacketFrame& frame) {
  std::lock_guard lock(this->_engineMutex);
  if (!this->_engine) {
    return;
  }
  this->_engine->process(frame);
  this->_packetCount.fetch_add(1);
}

void IdsController::startLabPipe() {
  this->_labPipe = std::make_unique<LabPipeServer>();
  this->_labPipe->start(
      [this](PacketFrame frame) { ingestFrame(frame); },
      [](std::vector<ArpTableEntry> table) { idsLabSetArpTable(std::move(table)); },
      []() { idsLabClearArpTable(); }, [](std::uint64_t) {});
}

void IdsController::stopLabPipe() {
  if (this->_labPipe) {
    this->_labPipe->stop();
    this->_labPipe.reset();
  }
  idsLabClearArpTable();
}

void IdsController::captureThreadMain() {
  this->_hub->run(
      [this](const PacketFrame& frame) {
        if (this->_stopRequested.load()) {
          return;
        }
        ingestFrame(frame);
      },
      this->_opts.max_packets);
  this->_capturing.store(false);
  this->_stopRequested.store(false);
  {
    std::lock_guard lock(this->_statusMutex);
    this->_statusMessage = "Захват завершён";
  }
}

IdsControllerState IdsController::snapshotState() const {
  IdsControllerState state{};
  state.capturing = this->_capturing.load();
  state.packet_count = this->_packetCount.load();
  state.active_iface = this->_activeIface;
  std::lock_guard lock(this->_statusMutex);
  state.status_message = this->_statusMessage;
  return state;
}

std::vector<std::string> IdsController::pollTraceLines() {
  return PacketTraceLog::instance().drain();
}

std::vector<Alert> IdsController::pollAlerts() {
  if (!this->_capturing.load() && this->_captureThread.joinable()) {
    this->_captureThread.join();
  }
  if (!this->_alertQueue) {
    return {};
  }
  return this->_alertQueue->drain();
}
