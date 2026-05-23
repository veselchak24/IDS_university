#define WIN32_LEAN_AND_MEAN
#include "net/ipv4.hpp"

#include <winsock2.h>
#include <ws2tcpip.h>

#include <cstdio>
#include <string>

std::uint32_t parse_ipv4_be(const std::string& text) {
  in_addr addr{};
  if (InetPtonA(AF_INET, text.c_str(), &addr) != 1) {
    return 0;
  }
  return addr.S_un.S_addr;
}

std::string guess_gateway_from_host_ip(const std::string& host_ip) {
  unsigned a = 0;
  unsigned b = 0;
  unsigned c = 0;
  unsigned d = 0;
  if (std::sscanf(host_ip.c_str(), "%u.%u.%u.%u", &a, &b, &c, &d) != 4) {
    return {};
  }
  if (a == 10) {
    return "10.0.0.1";
  }
  if (a == 172 && b >= 16 && b <= 31) {
    return "172." + std::to_string(b) + ".0.1";
  }
  if (a == 192 && b == 168) {
    return "192.168." + std::to_string(c) + ".1";
  }
  return std::to_string(a) + "." + std::to_string(b) + "." + std::to_string(c) + ".1";
}
