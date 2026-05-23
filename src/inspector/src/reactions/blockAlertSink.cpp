#include "reactions/blockAlertSink.hpp"

#include "reactions/trafficBlocker.hpp"

#include <iostream>

void BlockAlertSink::emit(const Alert& alert) {
  if (alert.blockRemoteIp == 0) {
    return;
  }
  std::string detail;
  const bool ok = tryBlockInboundIpv4(alert.blockRemoteIp, detail);
  std::cerr << "[" << alert.ruleId << "][block] " << detail << "\n";
  if (!ok) {
    std::cerr << "  (предупреждение показано, трафик не заблокирован)\n";
  }
}
