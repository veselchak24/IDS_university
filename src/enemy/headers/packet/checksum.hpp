#pragma once

// IPv4 header checksum и TCP checksum (RFC 793 pseudo-header)
// См. Packet/checksum.cpp

#include <cstddef>
#include <cstdint>
#include <vector>

std::uint16_t ip_checksum(const std::uint8_t* data, std::size_t len);
std::uint16_t tcp_checksum(std::uint32_t src_be, std::uint32_t dst_be, const std::uint8_t* tcp,
                           std::size_t tcp_len);
