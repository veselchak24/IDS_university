#include "parsers/arpParser.hpp"

namespace {

constexpr std::size_t kEthHdr = 14;
constexpr uint16_t kEtherTypeArp = 0x0806;
constexpr std::size_t kArpPayloadMin = 28;

}  // namespace

// Проверяет длину, EtherType ARP, hw=Ethernet proto=IPv4. Копирует поля в ArpPacketView
std::optional<ArpPacketView> parseArpFromEthernet(const uint8_t* data, std::size_t len) {
  if (len < kEthHdr + kArpPayloadMin) {
    return std::nullopt;
  }
  const uint16_t etype = static_cast<uint16_t>((data[12] << 8) | data[13]);
  if (etype != kEtherTypeArp) {
    return std::nullopt;
  }
  const uint8_t* arp = data + kEthHdr;
  const uint16_t hw = static_cast<uint16_t>((arp[0] << 8) | arp[1]);
  const uint16_t proto = static_cast<uint16_t>((arp[2] << 8) | arp[3]);
  if (hw != 1 || proto != 0x0800) {
    return std::nullopt;
  }
  ArpPacketView view{};
  view.op = static_cast<uint16_t>((arp[6] << 8) | arp[7]);
  for (int i = 0; i < 6; ++i) {
    view.sender_mac[i] = arp[8 + i];
    view.target_mac[i] = arp[18 + i];
  }
  view.sender_ip = (static_cast<uint32_t>(arp[14]) << 24) | (static_cast<uint32_t>(arp[15]) << 16) |
                   (static_cast<uint32_t>(arp[16]) << 8) | static_cast<uint32_t>(arp[17]);
  view.target_ip = (static_cast<uint32_t>(arp[24]) << 24) | (static_cast<uint32_t>(arp[25]) << 16) |
                   (static_cast<uint32_t>(arp[26]) << 8) | static_cast<uint32_t>(arp[27]);
  return view;
}
