#include "parsers/arpParser.hpp"
#include "parsers/packetParser.hpp"

#include <cstdio>
#include <vector>

namespace {

int failures = 0;

void expect_true(bool value, const char* msg) {
  if (!value) {
    std::fprintf(stderr, "FAIL: %s\n", msg);
    ++failures;
  }
}

}  // namespace

int main() {
  std::vector<uint8_t> frame = {
      0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
      0x08, 0x06, 0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x02, 0x00, 0x11,
      0x22, 0x33, 0x44, 0x55, 0xc0, 0xa8, 0x01, 0x0a, 0x00, 0x00, 0x00, 0x00,
      0x00, 0x00, 0xc0, 0xa8, 0x01, 0x01};

  const auto arp = parseArpFromEthernet(frame.data(), frame.size());
  expect_true(arp.has_value(), "ARP frame should parse");
  if (arp) {
    expect_true(arp->sender_ip == 0xC0A8010A, "ARP sender IP");
    expect_true(arp->target_ip == 0xC0A80101, "ARP target IP");
  }

  std::vector<uint8_t> tcp_frame(64, 0);
  tcp_frame[12] = 0x08;
  tcp_frame[13] = 0x00;
  tcp_frame[14] = 0x45;
  tcp_frame[16] = 0x00;
  tcp_frame[17] = 0x28;
  tcp_frame[23] = 0x06;
  tcp_frame[26] = 0xC0;
  tcp_frame[27] = 0xA8;
  tcp_frame[28] = 0x01;
  tcp_frame[29] = 0x0A;
  tcp_frame[30] = 0xC0;
  tcp_frame[31] = 0xA8;
  tcp_frame[32] = 0x01;
  tcp_frame[33] = 0x01;
  tcp_frame[34] = 0x00;
  tcp_frame[35] = 0x50;
  tcp_frame[46] = 0x50;
  tcp_frame[47] = 0x02;

  const auto ip = parseIpv4FromEthernet(tcp_frame.data(), tcp_frame.size());
  expect_true(ip.has_value(), "IPv4 frame should parse");
  if (ip) {
    const auto tcp = parseTcp(*ip);
    expect_true(tcp.has_value(), "TCP frame should parse");
    if (tcp) {
      expect_true((tcp->flags & kTcpFlagSyn) != 0, "флаг запроса на подключение");
    }
  }

  return failures == 0 ? 0 : 1;
}
