#include "lab/enemy_lab.hpp"

#include "core/logging.hpp"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

EnemyIdsLab::~EnemyIdsLab() {
  if (pipe_connected_) {
    pipe_.disconnect();
    pipe_connected_ = false;
  }
}

void EnemyIdsLab::init(const EnemyOptions& opts) {
  pipe_connected_ = false;
  harness_.init(opts.baseline_path, opts.rules_path);
}

bool EnemyIdsLab::try_connect_ids() {
#if defined(_WIN32)
  for (int attempt = 0; attempt < 15 && !pipe_connected_; ++attempt) {
    pipe_connected_ = pipe_.connect();
    if (!pipe_connected_) {
      Sleep(200);
    }
  }
#else
  pipe_connected_ = pipe_.connect();
#endif
  if (pipe_connected_) {
    enemy_log_line("Канал к ids.exe: подключено (предупреждения — в окне IDS)");
  } else {
    enemy_log_line(
        "ids.exe не слушает канал. Сначала «Старт» в IDS, затем «Запуск» здесь. "
        "Иначе — только локальный журнал ниже.");
  }
  return pipe_connected_;
}

void EnemyIdsLab::feed_frame(const std::vector<std::uint8_t>& eth_frame) {
  if (pipe_connected_ && pipe_.sendFrame(eth_frame)) {
    return;
  }
  harness_.feedFrame(eth_frame);
  log_alerts();
}

void EnemyIdsLab::advance_time_us(const std::uint64_t delta_us) {
  if (pipe_connected_ && pipe_.advanceTimeUs(delta_us)) {
    return;
  }
  harness_.advanceTimeUs(delta_us);
}

void EnemyIdsLab::set_arp_table(std::vector<ArpTableEntry> entries) {
  if (pipe_connected_ && pipe_.setArpTable(entries)) {
    return;
  }
  harness_.setArpTable(std::move(entries));
}

void EnemyIdsLab::clear_arp_table() {
  if (pipe_connected_) {
    pipe_.clearArpTable();
  }
  harness_.clearArpTable();
}

void EnemyIdsLab::log_alerts() {
  for (const auto& alert : harness_.drainAlerts()) {
    enemy_log() << "[IDS локально][" << alert.severity << "][" << alert.ruleId << "] "
                << alert.message << '\n';
  }
}
