#pragma once

#include <cstdint>
#include <optional>
#include <string>

/// Эталонные IP/MAC шлюза и DHCP из baseline.json
struct BaselineConfig {
  std::optional<uint32_t> gateway_ip;
  std::optional<uint32_t> dhcp_server_ip;
  std::optional<uint64_t> gateway_mac;
  std::optional<uint64_t> dhcp_server_mac;
};

/// Загрузка baseline.json. При ошибке — IdsException
void loadBaselineConfig(const std::string& path, BaselineConfig& out);
/// Парсинг IPv4 из текста JSON. При ошибке — IdsException
uint32_t parseIpv4Text(const std::string& text);
/// Парсинг MAC вида aa:bb:cc:dd:ee:ff
std::optional<uint64_t> parseMacText(const std::string& text);
/// MAC в шестнадцатеричную строку
std::string macToString(uint64_t mac);
