#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

/// Параметры командной строки ids.exe (консоль и GUI)
struct CliOptions {
  bool cli{false};
  bool list_only{false};
  bool list_verbose{false};
  std::string iface;
  std::vector<std::string> ifaces;
  int iface_index{-1};
  bool iface_all{false};
  std::string iface_match;
  bool include_loopback{false};
  std::string read_file;
  std::string bpf{"ip or arp"};
  int max_packets{-1};
  std::size_t syn_threshold{40};
  std::size_t port_scan_threshold{20};
  std::uint64_t window_ms{1000};
  std::string mode{"nids"};
  std::string baseline_path{"config/baseline.json"};
  std::string rules_path{"config/rules.yaml"};
  std::string log_path;
  bool block_traffic{false};
  bool block_cleanup_on_exit{true};
  bool packet_trace{false};
};

/// Разбор argv. При --help возвращает false (нужно выйти с кодом 0). При ошибке — IdsException
bool parseCliOptions(int argc, char** argv, CliOptions& out);
/// Краткая справка по аргументам в stderr
void printUsage(const char* argv0);
/// true, если без SDL нужно работать в консоли (есть --cli, --list, захват и т.д.)
bool cliOptionsImplyConsole(const CliOptions& opts);
