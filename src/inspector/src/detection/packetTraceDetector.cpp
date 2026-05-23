#include "detection/packetTraceDetector.hpp"

#include "detection/packetTraceLog.hpp"
#include "parsers/arpParser.hpp"
#include "parsers/packetParser.hpp"

#include <cstdio>
#include <iostream>
#include <string>

namespace {

constexpr std::size_t kMaxPrintPerSecond = 28;
constexpr std::uint64_t kWindowUs = 1'000'000;

std::string format_mac(const uint8_t mac[6]) {
  char buf[24]{};
  std::snprintf(buf, sizeof buf, "%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1], mac[2], mac[3],
                mac[4], mac[5]);
  return buf;
}

std::string tcp_flags_label(uint8_t flags) {
  std::string out;
  if (flags & kTcpFlagSyn) {
    out += "запрос ";
  }
  if (flags & kTcpFlagAck) {
    out += "ACK ";
  }
  if (flags & kTcpFlagRst) {
    out += "RST ";
  }
  if ((flags & 0x01) != 0) {
    out += "FIN ";
  }
  if ((flags & 0x08) != 0) {
    out += "PSH ";
  }
  if (out.empty()) {
    return "—";
  }
  if (!out.empty() && out.back() == ' ') {
    out.pop_back();
  }
  return out;
}

const char* arp_op_label(uint16_t op) {
  if (op == 1) {
    return "who-has";
  }
  if (op == 2) {
    return "reply";
  }
  return "op?";
}

std::string format_tcp_line(const TcpPacketView& tcp) {
  char src[64]{};
  char dst[64]{};
  ipv4ToString(tcp.ip.src, src, sizeof src);
  ipv4ToString(tcp.ip.dst, dst, sizeof dst);
  return std::string("TCP ") + tcp_flags_label(tcp.flags) + " " + src + ":" +
         std::to_string(tcp.sport) + " → " + dst + ":" + std::to_string(tcp.dport);
}

std::string format_arp_line(const ArpPacketView& arp) {
  char sip[64]{};
  char tip[64]{};
  ipv4ToString(arp.sender_ip, sip, sizeof sip);
  ipv4ToString(arp.target_ip, tip, sizeof tip);
  return std::string("ARP ") + arp_op_label(arp.op) + " " + sip + " @" + format_mac(arp.sender_mac) +
         " → " + tip;
}

}  // namespace

void PacketTraceDetector::onPacket(const ParsedPacket& packet, const PacketFrame& frame) {
  std::string body;
  if (const auto* tcp = std::get_if<TcpPacketView>(&packet)) {
    body = format_tcp_line(*tcp);
  } else if (const auto* arp = std::get_if<ArpPacketView>(&packet)) {
    body = format_arp_line(*arp);
  } else {
    return;
  }

  const std::string line = "[trace] " + body;
  PacketTraceLog::instance().push(line);

  if (frame.ts_us == 0 || frame.ts_us - this->_windowStartUs > kWindowUs) {
    if (this->_suppressedInWindow > 0) {
      std::cout << "[trace] … ещё " << this->_suppressedInWindow << " кадр(ов) за прошлую секунду\n";
    }
    this->_windowStartUs = frame.ts_us;
    this->_printedInWindow = 0;
    this->_suppressedInWindow = 0;
  }

  if (this->_printedInWindow < kMaxPrintPerSecond) {
    std::cout << line << '\n';
    ++this->_printedInWindow;
  } else {
    ++this->_suppressedInWindow;
  }
}

void registerPacketTraceDetector(IdsEngine& engine) {
  engine.registerDetector(std::make_unique<PacketTraceDetector>());
}
