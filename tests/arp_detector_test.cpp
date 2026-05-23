#include "core/packetFrame.hpp"
#include "detection/attacks/nids/arpIpMacConflictDetector.hpp"
#include "parsers/arpParser.hpp"
#include "reactions/reactionManager.hpp"

#include <cstdio>
#include <memory>
#include <vector>

namespace {

int failures = 0;

void expect_true(bool value, const char* msg) {
  if (!value) {
    std::fprintf(stderr, "FAIL: %s\n", msg);
    ++failures;
  }
}

class CountingSink final : public IAlertSink {
 public:
  void emit(const Alert& alert) override {
    ++count;
    last_id = alert.ruleId;
  }
  int count{0};
  std::string last_id;
};

}  // namespace

int main() {
  ReactionManager reactions;
  auto sink = std::make_unique<CountingSink>();
  CountingSink* counter = sink.get();
  reactions.addSink(std::move(sink));

  ArpIpMacConflictDetector detector(reactions);

  std::vector<uint8_t> frame = {
      0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x66,
      0x08, 0x06, 0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x02, 0x00, 0x11,
      0x22, 0x33, 0x44, 0x66, 0xc0, 0xa8, 0x01, 0x0a, 0x00, 0x00, 0x00, 0x00,
      0x00, 0x00, 0xc0, 0xa8, 0x01, 0x01};

  const auto arp = parseArpFromEthernet(frame.data(), frame.size());
  expect_true(arp.has_value(), "ARP parse for detector test");
  if (!arp) {
    return 1;
  }

  PacketFrame pkt{};
  pkt.ts_us = 1;
  pkt.capture_iface = "test";
  detector.onPacket(*arp, pkt);

  frame[27] = 0x77;
  const auto arp2 = parseArpFromEthernet(frame.data(), frame.size());
  if (arp2) {
    pkt.ts_us = 2;
    detector.onPacket(*arp2, pkt);
  }

  expect_true(counter->count >= 1, "ARP conflict should emit at least one alert");
  return failures == 0 ? 0 : 1;
}
