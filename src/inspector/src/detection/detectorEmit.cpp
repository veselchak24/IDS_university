#include "detection/detectorEmit.hpp"

#include "parsers/packetParser.hpp"
#include "reactions/alert.hpp"

std::string formatIpv4(const std::uint32_t addrBe) {
  char buf[64]{};
  ipv4ToString(addrBe, buf, sizeof buf);
  return std::string(buf);
}

void emitDetectionAlert(ReactionManager& reactions, const std::string& ruleId,
                          const std::string& severity, const std::string& message,
                          const PacketFrame& frame, const uint32_t blockRemoteIp) {
  Alert alert{};
  alert.ruleId = ruleId;
  alert.severity = severity;
  alert.message = message;
  alert.ts_us = frame.ts_us;
  alert.capture_iface = frame.capture_iface;
  alert.blockRemoteIp = blockRemoteIp;
  reactions.emit(alert);
}
