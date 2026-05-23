#pragma once

// Минимальные Ethernet-кадры для ids_enemy → IDS (lab pipe)
// См. Реализацию и карту полей в packet/frames.cpp

#include <cstdint>
#include <vector>

// ARP over Ethernet (42 байта). Op: 1=request, 2=reply
std::vector<std::uint8_t> build_arp_frame(const std::uint8_t dst_mac[6], const std::uint8_t src_mac[6],
                                          std::uint32_t sender_ip_be, std::uint32_t target_ip_be,
                                          std::uint16_t op);

// IPv4/TCP RST (54 байта). IP и порты — network byte order (big-endian)
std::vector<std::uint8_t> build_tcp_rst_frame(const std::uint8_t src_mac[6],
                                              const std::uint8_t dst_mac[6],
                                              std::uint32_t src_ip_be, std::uint32_t dst_ip_be,
                                              std::uint16_t sport, std::uint16_t dport);

// IPv4/TCP SYN — тот же layout, tcp[13]=0x02
std::vector<std::uint8_t> build_tcp_syn_frame(const std::uint8_t src_mac[6],
                                              const std::uint8_t dst_mac[6],
                                              std::uint32_t src_ip_be, std::uint32_t dst_ip_be,
                                              std::uint16_t sport, std::uint16_t dport);
