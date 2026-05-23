#include "app/idsSetup.hpp"

#include "config/baselineConfig.hpp"
#include "core/idsException.hpp"
#include "detection/attacks/attacksIndex.hpp"
#include "detection/hips/arpTable.hpp"
#include "detection/packetTraceDetector.hpp"
#include "rules/ruleEngine.hpp"
#include "rules/ruleParser.hpp"

#include <fstream>
#include <iostream>

namespace {

std::string syncBaselineMacsFromOs(BaselineConfig& baseline) {
  std::string info_out;
  auto update_mac = [&](const char* label, std::optional<uint32_t>& ip,
                        std::optional<uint64_t>& mac) {
    if (!ip) {
      return;
    }
    try {
      const auto found = lookupOsArpMac(*ip);
      if (!found || isZeroMac(*found)) {
        return;
      }
      if (!mac || isZeroMac(*mac) || *mac != *found) {
        const std::string was = mac ? macToString(*mac) : "(none)";
        mac = *found;
        if (!info_out.empty()) {
          info_out += "; ";
        }
        info_out += std::string(label) + " MAC " + was + " -> " + macToString(*found);
      }
    } catch (const IdsException& e) {
      if (info_out.empty()) {
        info_out = std::string("ARP lookup: ") + e.what();
      }
    }
  };
  update_mac("gateway", baseline.gateway_ip, baseline.gateway_mac);
  update_mac("dhcp", baseline.dhcp_server_ip, baseline.dhcp_server_mac);
  return info_out;
}

}  // namespace

void registerNidsDetectors(IdsEngine& engine, const CliOptions& opts, const BaselineConfig& baseline,
                             ReactionManager& reactions) {
  engine.registerDetector(
      std::make_unique<SynBurstDetector>(opts.syn_threshold, opts.window_ms * 1000, reactions));
  engine.registerDetector(std::make_unique<RstUnknownIpDetector>(reactions));
  engine.registerDetector(
      std::make_unique<TcpPortScanDetector>(opts.port_scan_threshold, opts.window_ms * 1000,
                                            reactions));
  engine.registerDetector(std::make_unique<ArpGatewaySpoofDetector>(baseline, reactions));
  engine.registerDetector(std::make_unique<ArpDhcpSpoofDetector>(baseline, reactions));
  engine.registerDetector(std::make_unique<ArpIpMacConflictDetector>(reactions));
}

void registerHipsDetectors(IdsEngine& engine, const BaselineConfig& baseline,
                             ReactionManager& reactions) {
  engine.registerDetector(std::make_unique<HipsArpTableConflictDetector>(reactions));
  engine.registerDetector(std::make_unique<HipsDhcpArpMismatchDetector>(baseline, reactions));
}

void registerOptionalDetectors(IdsEngine& engine, const CliOptions& opts) {
  if (opts.packet_trace) {
    registerPacketTraceDetector(engine);
  }
}

std::string loadBaselineFromOptions(const CliOptions& opts, BaselineConfig& baseline) {
  if (opts.baseline_path.empty()) {
    return {};
  }
  std::ifstream baseline_file(opts.baseline_path);
  if (!baseline_file.good()) {
    return "Baseline config not found, continuing without baseline: " + opts.baseline_path;
  }
  loadBaselineConfig(opts.baseline_path, baseline);
  const std::string sync_info = syncBaselineMacsFromOs(baseline);
  if (!sync_info.empty()) {
    return "Baseline synced from OS ARP: " + sync_info;
  }
  return {};
}

void registerRulesEngine(IdsEngine& engine, const CliOptions& opts, ReactionManager& reactions) {
  if (opts.rules_path.empty()) {
    return;
  }
  std::vector<RuleDefinition> rules;
  loadRulesYaml(opts.rules_path, rules);
  engine.registerDetector(std::make_unique<RuleEngine>(std::move(rules), reactions));
}
