#include "parsers/packetDispatcher.hpp"

#include "parsers/arpParser.hpp"
#include "parsers/packetParser.hpp"

ParsedPacket dispatchPacket(const PacketFrame& frame, DispatcherStats& stats) {
  if (frame.datalink != kLinkTypeEthernet) {
    ++stats.unsupportedLink;
    return ParsedPacketNone{};
  }

  const uint8_t* data = frame.data.data();
  const std::size_t len = frame.data.size();
  if (len < 14) {
    ++stats.unparsed;
    return ParsedPacketNone{};
  }

  const uint16_t etype = static_cast<uint16_t>((data[12] << 8) | data[13]);
  if (etype == 0x0800) {
    auto ip = parseIpv4FromEthernet(data, len);
    if (!ip) {
      ++stats.unparsed;
      return ParsedPacketNone{};
    }

    auto tcp = parseTcp(*ip);
    if (!tcp) {
      ++stats.unparsed;
      return ParsedPacketNone{};
    }
    return *tcp;
  }

  if (etype == 0x0806) {
    auto arp = parseArpFromEthernet(data, len);
    if (!arp) {
      ++stats.unparsed;
      return ParsedPacketNone{};
    }
    return *arp;
  }

  ++stats.unparsed;
  return ParsedPacketNone{};
}
