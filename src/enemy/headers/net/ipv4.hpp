#pragma once

#include <cstdint>
#include <string>

// Строка "a.b.c.d" → IPv4 в network byte order (как в полях build_*_frame)
std::uint32_t parse_ipv4_be(const std::string& text);
std::string guess_gateway_from_host_ip(const std::string& host_ip);
