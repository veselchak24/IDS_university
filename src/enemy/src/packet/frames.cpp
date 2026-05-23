// Сборка минимальных Ethernet-кадров для локальной подачи в IDS (pipe / lab)
// Формат: Ethernet II → (ARP | IPv4 → TCP). Без VLAN, без опций IP/TCP, без payload
//
// Общая схема смещений (байты от начала кадра):
// [0..5] dst MAC
// [6..11] src MAC
// [12..13] EtherType (big-endian): 0x0806 = ARP, 0x0800 = IPv4
// [14..] тело L3 (ARP 28 байт или IPv4 20 байт + TCP 20 байт)
//
// IPv4-заголовок начинается с offset 14 (ip = frame + 14):
// ip[0] 0x45 — версия 4, IHL 5 (заголовок 20 байт, без options)
// ip[1] DSCP/ECN (0)
// ip[2..3] total length (big-endian), для TCP без данных: 0x0028 = 40 = 20 IP + 20 TCP
// ip[8] TTL
// ip[9] next protocol: 6 = TCP (так читает parsers/packetParser.cpp в IDS)
// ip[10..11] header checksum
// ip[12..15] src IPv4 (big-endian, network byte order)
// ip[16..19] dst IPv4
//
// TCP-заголовок с offset 34 (tcp = frame + 14 + 20):
// tcp[0..1] src port (BE)
// tcp[2..3] dst port (BE)
// tcp[12] data offset в старших 4 битах: 0x50 → offset 5 → 20 байт заголовка
// tcp[13] flags (нижние 6 бит NF): 0x02 SYN, 0x04 RST — так читает IDS (tcp[13])
// tcp[16..17] checksum TCP (с учётом pseudo-header)

#include "packet/frames.hpp"

#include "packet/checksum.hpp"

#include <cstring>

namespace {

constexpr std::size_t kEthHeaderLen = 14;
constexpr std::size_t kIpv4HeaderLen = 20;
constexpr std::size_t kTcpHeaderLen = 20;
constexpr std::size_t kArpPayloadLen = 28;

constexpr std::uint8_t kEthertypeArpHi = 0x08;
constexpr std::uint8_t kEthertypeArpLo = 0x06;
constexpr std::uint8_t kEthertypeIpv4Hi = 0x08;
constexpr std::uint8_t kEthertypeIpv4Lo = 0x00;

void write_eth_header(std::uint8_t* frame, const std::uint8_t dst_mac[6],
                      const std::uint8_t src_mac[6], const std::uint8_t ethertype_hi,
                      const std::uint8_t ethertype_lo) {
  std::memcpy(frame, dst_mac, 6);
  std::memcpy(frame + 6, src_mac, 6);
  frame[12] = ethertype_hi;
  frame[13] = ethertype_lo;
}

void write_ipv4_tcp_headers(std::uint8_t* frame, const std::uint32_t src_ip_be,
                            const std::uint32_t dst_ip_be, const std::uint16_t sport,
                            const std::uint16_t dport, const std::uint8_t tcp_flags) {
  std::uint8_t* ip = frame + kEthHeaderLen;
  ip[0] = 0x45;  // IPv4, IHL=5
  ip[1] = 0x00;
  ip[2] = 0x00;
  ip[3] = static_cast<std::uint8_t>(kIpv4HeaderLen + kTcpHeaderLen);  // 0x28
  ip[8] = 0x40;  // TTL 64
  ip[9] = 0x06;  // TCP
  std::memcpy(ip + 12, &src_ip_be, 4);
  std::memcpy(ip + 16, &dst_ip_be, 4);
  const std::uint16_t ip_csum = ip_checksum(ip, kIpv4HeaderLen);
  ip[10] = static_cast<std::uint8_t>(ip_csum >> 8);
  ip[11] = static_cast<std::uint8_t>(ip_csum & 0xff);

  std::uint8_t* tcp = ip + kIpv4HeaderLen;
  tcp[0] = static_cast<std::uint8_t>(sport >> 8);
  tcp[1] = static_cast<std::uint8_t>(sport & 0xff);
  tcp[2] = static_cast<std::uint8_t>(dport >> 8);
  tcp[3] = static_cast<std::uint8_t>(dport & 0xff);
  tcp[12] = 0x50;  // reserved=0, data offset=5 (20 bytes)
  tcp[13] = tcp_flags;
  const std::uint16_t tsum = tcp_checksum(src_ip_be, dst_ip_be, tcp, kTcpHeaderLen);
  tcp[16] = static_cast<std::uint8_t>(tsum >> 8);
  tcp[17] = static_cast<std::uint8_t>(tsum & 0xff);
}

}  // namespace

// ARP (Ethernet): 42 байта = 14 Ethernet + 28 RFC 826 payload
// Поля ARP с offset 14 (все многобайтовые — big-endian):
// [14..15] htype 1 = Ethernet
// [16..17] ptype 0x0800 = IPv4
// [18] hlen 6, [19] plen 4
// [20..21] opcode: 1=request, 2=reply (kArpReply в constants.hpp)
// [22..27] sender hardware (MAC отправителя)
// [28..31] sender protocol (IPv4)
// [32..37] target hardware (в reply часто дублируют MAC «жертвы»)
// [38..41] target protocol (IPv4)
std::vector<std::uint8_t> build_arp_frame(const std::uint8_t dst_mac[6], const std::uint8_t src_mac[6],
                                          const std::uint32_t sender_ip_be,
                                          const std::uint32_t target_ip_be, const std::uint16_t op) {
  std::vector<std::uint8_t> frame(kEthHeaderLen + kArpPayloadLen);
  write_eth_header(frame.data(), dst_mac, src_mac, kEthertypeArpHi, kEthertypeArpLo);

  std::uint8_t* arp = frame.data() + kEthHeaderLen;
  arp[0] = 0x00;
  arp[1] = 0x01;  // HTYPE Ethernet
  arp[2] = 0x08;
  arp[3] = 0x00;  // PTYPE IPv4
  arp[4] = 0x06;  // hardware address length
  arp[5] = 0x04;  // protocol address length
  arp[6] = static_cast<std::uint8_t>(op >> 8);
  arp[7] = static_cast<std::uint8_t>(op & 0xff);
  std::memcpy(arp + 8, src_mac, 6);
  std::memcpy(arp + 14, &sender_ip_be, 4);
  std::memcpy(arp + 18, dst_mac, 6);
  std::memcpy(arp + 24, &target_ip_be, 4);
  return frame;
}

// TCP RST: 54 байта = Ethernet + IPv4 (20) + TCP (20), без данных
std::vector<std::uint8_t> build_tcp_rst_frame(const std::uint8_t src_mac[6],
                                              const std::uint8_t dst_mac[6],
                                              const std::uint32_t src_ip_be,
                                              const std::uint32_t dst_ip_be, const std::uint16_t sport,
                                              const std::uint16_t dport) {
  std::vector<std::uint8_t> frame(kEthHeaderLen + kIpv4HeaderLen + kTcpHeaderLen);
  write_eth_header(frame.data(), dst_mac, src_mac, kEthertypeIpv4Hi, kEthertypeIpv4Lo);
  write_ipv4_tcp_headers(frame.data(), src_ip_be, dst_ip_be, sport, dport, 0x04);  // RST
  return frame;
}

// TCP SYN: тот же каркас, flags=0x02. Checksum пересчитывается после смены flags
std::vector<std::uint8_t> build_tcp_syn_frame(const std::uint8_t src_mac[6],
                                              const std::uint8_t dst_mac[6],
                                              const std::uint32_t src_ip_be,
                                              const std::uint32_t dst_ip_be, const std::uint16_t sport,
                                              const std::uint16_t dport) {
  auto frame = build_tcp_rst_frame(src_mac, dst_mac, src_ip_be, dst_ip_be, sport, dport);
  std::uint8_t* tcp = frame.data() + kEthHeaderLen + kIpv4HeaderLen;
  tcp[13] = 0x02;  // SYN
  const std::uint16_t tsum = tcp_checksum(src_ip_be, dst_ip_be, tcp, kTcpHeaderLen);
  tcp[16] = static_cast<std::uint8_t>(tsum >> 8);
  tcp[17] = static_cast<std::uint8_t>(tsum & 0xff);
  return frame;
}
