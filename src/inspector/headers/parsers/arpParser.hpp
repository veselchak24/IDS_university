#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>

// Разобранный ARP-кадр (Ethernet ARP для IPv4)
struct ArpPacketView {
  uint16_t op{};           // 1 = request, 2 = reply
  uint32_t sender_ip{};    // IPv4 отправителя, big-endian
  uint32_t target_ip{};    // IPv4 получателя, big-endian
  uint8_t sender_mac[6]{};
  uint8_t target_mac[6]{};
};

// Из сырого Ethernet-кадра извлекает ARP, если EtherType 0x0806 и формат Ethernet/IPv4
std::optional<ArpPacketView> parseArpFromEthernet(const uint8_t* data, std::size_t len);
