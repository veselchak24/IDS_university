#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>

/// Заголовок IPv4 и ссылка на payload (без разбора TCP/UDP)
struct IPv4PacketView {
  uint32_t src{};
  uint32_t dst{};
  uint8_t protocol{};
  const uint8_t* payload{};
  std::size_t payload_len{};
  std::size_t ip_total_len{};
};

/// TCP поверх IPv4: порты, флаги, указатель на данные после заголовка TCP
struct TcpPacketView {
  IPv4PacketView ip{};
  uint16_t sport{};
  uint16_t dport{};
  uint8_t flags{};
  const uint8_t* tcp_payload{};
  std::size_t tcp_payload_len{};
};

constexpr uint8_t kTcpFlagSyn = 0x02;
constexpr uint8_t kTcpFlagRst = 0x04;
constexpr uint8_t kTcpFlagAck = 0x10;

/// Ethernet 0x0800 → IPv4. Addr в полях src/dst — big-endian
std::optional<IPv4PacketView> parseIpv4FromEthernet(const uint8_t* data, std::size_t len);
/// protocol == 6: разбор TCP-заголовка из payload IPv4
std::optional<TcpPacketView> parseTcp(const IPv4PacketView& ip);
/// Печать IPv4 (big-endian) в buf. Возвращает buf
const char* ipv4ToString(uint32_t addrBe, char* buf, std::size_t bufLen);
