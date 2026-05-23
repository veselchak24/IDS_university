#pragma once

#include "core/options.hpp"
#include "detection/hips/arpTable.hpp"
#include "lab/idsLabHarness.hpp"
#include "lab/labPipeClient.hpp"

#include <cstdint>
#include <string>
#include <vector>

// Кадры → ids.exe (pipe) при «Старт» в IDS. Иначе встроенный IdsLabHarness
class EnemyIdsLab {
 public:
  ~EnemyIdsLab();
  void init(const EnemyOptions& opts);
  bool try_connect_ids();
  bool ids_connected() const { return pipe_connected_; }
  void feed_frame(const std::vector<std::uint8_t>& eth_frame);
  void advance_time_us(std::uint64_t delta_us);
  void set_arp_table(std::vector<ArpTableEntry> entries);
  void clear_arp_table();
  void log_alerts();
  IdsLabHarness& harness() { return harness_; }

 private:
  IdsLabHarness harness_;
  LabPipeClient pipe_;
  bool pipe_connected_{false};
};
