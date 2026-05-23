#include "parsers/packetParser.hpp"

#include <cstdio>

namespace {

constexpr std::size_t kEthHdr = 14;
constexpr uint16_t kEtherTypeIPv4 = 0x0800;

bool read_u16(const uint8_t* p, std::size_t avail, uint16_t* out) {
  if (avail < 2) {
    return false;
  }
  *out = static_cast<uint16_t>((p[0] << 8) | p[1]);
  return true;
}

bool read_u32(const uint8_t* p, std::size_t avail, uint32_t* out) {
  if (avail < 4) {
    return false;
  }
  *out = (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
         (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
  return true;
}

}  // namespace

std::optional<IPv4PacketView> parseIpv4FromEthernet(const uint8_t* data, std::size_t len) {
  if (len < kEthHdr) {
    return std::nullopt;
  }

  const uint16_t etype = static_cast<uint16_t>((data[12] << 8) | data[13]);
  if (etype != kEtherTypeIPv4) {
    return std::nullopt;
  }

  const uint8_t* ip = data + kEthHdr;
  const std::size_t rem = len - kEthHdr;
  if (rem < 20) {
    return std::nullopt;
  }

  const uint8_t ver_ihl = ip[0];
  if ((ver_ihl >> 4) != 4) {
    return std::nullopt;
  }

  const std::size_t ihl = (ver_ihl & 0x0Fu) * 4;
  if (ihl < 20 || ihl > rem) {
    return std::nullopt;
  }

  const uint16_t total_len = static_cast<uint16_t>((ip[2] << 8) | ip[3]);
  if (total_len < ihl || static_cast<std::size_t>(total_len) > rem) {
    return std::nullopt;
  }

  IPv4PacketView v{};
  v.protocol = ip[9];

  uint32_t src_be{};
  uint32_t dst_be{};
  if (!read_u32(ip + 12, ihl - 12, &src_be) || !read_u32(ip + 16, ihl - 16, &dst_be)) {
    return std::nullopt;
  }

  v.src = src_be;
  v.dst = dst_be;
  v.ip_total_len = total_len;
  v.payload = ip + ihl;
  v.payload_len = static_cast<std::size_t>(total_len) - ihl;
  return v;
}

std::optional<TcpPacketView> parseTcp(const IPv4PacketView& ip) {
  if (ip.protocol != 6 || ip.payload_len < 20) {
    return std::nullopt;
  }

  const uint8_t* tcp = ip.payload;
  const std::size_t tcp_len = ip.payload_len;

  const uint8_t data_offset = static_cast<uint8_t>((tcp[12] >> 4) & 0x0F);
  const std::size_t thl = static_cast<std::size_t>(data_offset) * 4;
  if (thl < 20 || thl > tcp_len) {
    return std::nullopt;
  }

  TcpPacketView t{};
  t.ip = ip;

  uint16_t sport{};
  uint16_t dport{};
  if (!read_u16(tcp, tcp_len, &sport) || !read_u16(tcp + 2, tcp_len - 2, &dport)) {
    return std::nullopt;
  }

  t.sport = sport;
  t.dport = dport;
  t.flags = tcp[13];
  t.tcp_payload = tcp + thl;
  t.tcp_payload_len = tcp_len - thl;
  return t;
}

const char* ipv4ToString(uint32_t addrBe, char* buf, std::size_t bufLen) {
  std::snprintf(buf, bufLen, "%u.%u.%u.%u", (addrBe >> 24) & 0xFFu, (addrBe >> 16) & 0xFFu,
                (addrBe >> 8) & 0xFFu, addrBe & 0xFFu);
  return buf;
}
