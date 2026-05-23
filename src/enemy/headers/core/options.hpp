#pragma once

#include <string>

struct EnemyOptions {
  std::string attack = "all";
  std::string target;
  std::string iface;
  int iface_index = -1;
  std::string gateway_ip;
  std::string victim_ip;
  std::string spoof_src = "10.254.254.254";
  std::string baseline_path = "config/baseline.json";
  std::string rules_path = "config/rules.yaml";
  int count = 50;
  int port_count = 30;
  int delay_ms = 800;
  bool list = false;
  bool help = false;
  bool cli = false;
  bool target_set = false;
  bool gateway_set = false;
  bool pause_on_exit = false;
};

struct EnemyIface {
  int index{};
  std::string name;
  std::string description;
};
