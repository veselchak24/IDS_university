#include "lab/idsLabHarness.hpp"

#include "app/cliOptions.hpp"
#include "app/idsSetup.hpp"
#include "core/idsEngine.hpp"
#include "core/packetFrame.hpp"
#include "detection/hips/arpTable.hpp"
#include "lab/arpTableLab.hpp"
#include "lab/collectingAlertSink.hpp"
#include "reactions/reactionManager.hpp"

namespace {

class CollectingSinkAdapter final : public IAlertSink {
 public:
  explicit CollectingSinkAdapter(CollectingAlertSink& target) : _target(target) {}
  void emit(const Alert& alert) override { this->_target.emit(alert); }

 private:
  CollectingAlertSink& _target;
};

}  // namespace

struct IdsLabHarness::Impl {
  IdsEngine engine;
  ReactionManager reactions;
  CollectingAlertSink collector;
  std::uint64_t ts_us{1};
};

IdsLabHarness::IdsLabHarness() : _impl(std::make_unique<Impl>()) {}

IdsLabHarness::~IdsLabHarness() = default;

void IdsLabHarness::init(const std::string& baseline_path, const std::string& rules_path) {
  idsLabClearArpTable();
  this->_impl = std::make_unique<Impl>();
  this->_impl->reactions.addSink(std::make_unique<CollectingSinkAdapter>(this->_impl->collector));

  CliOptions opts{};
  opts.mode = "all";
  opts.baseline_path = baseline_path;
  opts.rules_path = rules_path;
  opts.syn_threshold = 40;
  opts.port_scan_threshold = 20;
  opts.window_ms = 1000;

  BaselineConfig baseline{};
  loadBaselineFromOptions(opts, baseline);
  registerNidsDetectors(this->_impl->engine, opts, baseline, this->_impl->reactions);
  registerHipsDetectors(this->_impl->engine, baseline, this->_impl->reactions);
  registerRulesEngine(this->_impl->engine, opts, this->_impl->reactions);
}

void IdsLabHarness::advanceTimeUs(const std::uint64_t deltaUs) { this->_impl->ts_us += deltaUs; }

void IdsLabHarness::feedFrame(const std::vector<std::uint8_t>& ethFrame) {
  PacketFrame frame{};
  frame.capture_iface = "lab";
  frame.ts_us = this->_impl->ts_us++;
  frame.datalink = kLinkTypeEthernet;
  frame.data = ethFrame;
  this->_impl->engine.process(frame);
}

void IdsLabHarness::setArpTable(std::vector<ArpTableEntry> entries) {
  idsLabSetArpTable(std::move(entries));
}

void IdsLabHarness::clearArpTable() { idsLabClearArpTable(); }

std::vector<Alert> IdsLabHarness::drainAlerts() { return this->_impl->collector.drain(); }
