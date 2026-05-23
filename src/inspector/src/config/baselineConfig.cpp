#include "config/baselineConfig.hpp"

#include "core/idsException.hpp"

#include <cctype>
#include <cstdio>
#include <fstream>
#include <sstream>

uint32_t parseIpv4Text(const std::string& text) {
  unsigned a = 0;
  unsigned b = 0;
  unsigned c = 0;
  unsigned d = 0;
  char dot = 0;
  std::istringstream ss(text);
  ss >> a >> dot >> b >> dot >> c >> dot >> d;
  if (ss.fail() || a > 255 || b > 255 || c > 255 || d > 255) {
    throw IdsException("Invalid IPv4 address: " + text);
  }
  return (a << 24) | (b << 16) | (c << 8) | d;
}

std::optional<uint64_t> parseMacText(const std::string& text) {
  unsigned v[6]{};
  char sep = 0;
  std::istringstream ss(text);
  ss >> std::hex >> v[0] >> sep >> v[1] >> sep >> v[2] >> sep >> v[3] >> sep >> v[4] >> sep >>
      v[5];
  if (ss.fail()) {
    return std::nullopt;
  }
  uint64_t mac = 0;
  for (int i = 0; i < 6; ++i) {
    mac = (mac << 8) | v[i];
  }
  return mac;
}

std::string macToString(uint64_t mac) {
  char buf[32]{};
  std::snprintf(buf, sizeof(buf), "%02X:%02X:%02X:%02X:%02X:%02X",
                static_cast<unsigned>((mac >> 40) & 0xFF), static_cast<unsigned>((mac >> 32) & 0xFF),
                static_cast<unsigned>((mac >> 24) & 0xFF), static_cast<unsigned>((mac >> 16) & 0xFF),
                static_cast<unsigned>((mac >> 8) & 0xFF), static_cast<unsigned>(mac & 0xFF));
  return buf;
}

namespace {

std::string extractJsonString(const std::string& content, const std::string& key) {
  const std::string token = "\"" + key + "\"";
  const auto pos = content.find(token);
  if (pos == std::string::npos) {
    return {};
  }
  const auto colon = content.find(':', pos);
  const auto first_quote = content.find('"', colon + 1);
  const auto second_quote = content.find('"', first_quote + 1);
  if (first_quote == std::string::npos || second_quote == std::string::npos) {
    return {};
  }
  return content.substr(first_quote + 1, second_quote - first_quote - 1);
}

uint64_t parseMacTextRequired(const std::string& text, const char* field) {
  const auto mac = parseMacText(text);
  if (!mac) {
    throw IdsException(std::string("Invalid MAC in baseline field ") + field + ": " + text);
  }
  return *mac;
}

}  // namespace

void loadBaselineConfig(const std::string& path, BaselineConfig& out) {
  std::ifstream in(path);
  if (!in) {
    throw IdsException("Cannot open baseline config: " + path);
  }
  std::ostringstream ss;
  ss << in.rdbuf();
  const std::string content = ss.str();

  const std::string gateway_ip = extractJsonString(content, "gateway_ip");
  if (!gateway_ip.empty()) {
    out.gateway_ip = parseIpv4Text(gateway_ip);
  }
  const std::string dhcp_ip = extractJsonString(content, "dhcp_server_ip");
  if (!dhcp_ip.empty()) {
    out.dhcp_server_ip = parseIpv4Text(dhcp_ip);
  }
  const std::string gateway_mac = extractJsonString(content, "gateway_mac");
  if (!gateway_mac.empty()) {
    out.gateway_mac = parseMacTextRequired(gateway_mac, "gateway_mac");
  }
  const std::string dhcp_mac = extractJsonString(content, "dhcp_server_mac");
  if (!dhcp_mac.empty()) {
    out.dhcp_server_mac = parseMacTextRequired(dhcp_mac, "dhcp_server_mac");
  }
}
