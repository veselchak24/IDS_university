#include "app/idsApp.hpp"

#include "app/captureRequest.hpp"
#include "app/idsSetup.hpp"
#include "capture/captureHub.hpp"
#include "capture/interfaceCatalog.hpp"
#include "config/baselineConfig.hpp"
#include "core/idsEngine.hpp"
#include "reactions/alertSink.hpp"
#include "reactions/reactionManager.hpp"
#include "reactions/trafficBlocker.hpp"

#include <iostream>

int runIdsApp(const CliOptions& opts) {
  try {
    if (opts.list_only) {
      const auto ifaces = listInterfaces();
      if (opts.list_verbose) {
        printInterfaceList(ifaces, std::cout);
      } else {
        for (const auto& iface : ifaces) {
          std::cout << iface.name << "\n";
        }
      }
      return 0;
    }

    ReactionManager reactions;
    for (auto& sink : buildAlertSinks(opts.log_path, opts.block_traffic)) {
      reactions.addSink(std::move(sink));
    }

    if (opts.block_traffic) {
      std::cerr << "Режим блокировки: inbound block через брандмауэр Windows (--block).\n";
    }

    BaselineConfig baseline{};
    const std::string baseline_info = loadBaselineFromOptions(opts, baseline);
    if (!baseline_info.empty()) {
      std::cerr << baseline_info << "\n";
    }

    IdsEngine engine;
    registerOptionalDetectors(engine, opts);
    if (opts.packet_trace) {
      std::cerr << "Трассировка: TCP/ARP в консоль и GUI (--trace).\n";
    }
    if (opts.mode == "nids" || opts.mode == "all") {
      registerNidsDetectors(engine, opts, baseline, reactions);
    }
    if (opts.mode == "hips" || opts.mode == "all") {
      registerHipsDetectors(engine, baseline, reactions);
    }

    registerRulesEngine(engine, opts, reactions);

    CaptureHub hub;
    if (!opts.read_file.empty()) {
      hub.openOffline(opts.read_file, opts.bpf);
    } else {
      const auto catalog = listInterfaces();
      const auto request = makeInterfaceRequest(opts);
      const auto names = resolveLiveInterfaceNames(catalog, request);
      hub.openLive(names, opts.bpf);
    }

    hub.run([&](const PacketFrame& frame) { engine.process(frame); }, opts.max_packets);

    if (opts.block_traffic && opts.block_cleanup_on_exit) {
      cleanupIdsFirewallRules();
    }
    return 0;
  } catch (const std::exception& e) {
    std::cerr << e.what() << "\n";
    return 1;
  }
}
