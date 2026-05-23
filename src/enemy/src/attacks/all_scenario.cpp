#include "attacks/attacks.hpp"

#include "core/logging.hpp"

#include <chrono>
#include <thread>

namespace {

void sleep_ms(const int ms) {
  std::this_thread::sleep_for(std::chrono::milliseconds(ms));
}

}  // namespace

bool attack_all(const EnemyOptions& opts, EnemyIdsLab& lab) {
  enemy_log() << "=== Все сценарии (локальная подача в IDS) ===\n\n";
  attack_syn_flood(opts, lab);
  sleep_ms(opts.delay_ms);
  attack_port_scan(opts, lab);
  sleep_ms(opts.delay_ms);
  attack_tcp_rst(opts, lab);
  sleep_ms(opts.delay_ms);
  attack_arp_conflict(opts, lab);
  sleep_ms(opts.delay_ms);
  attack_arp_gateway(opts, lab);
  sleep_ms(opts.delay_ms);
  attack_hips_arp_table(opts, lab);
  sleep_ms(opts.delay_ms);
  attack_hips_dhcp_mismatch(opts, lab);
  enemy_log_line("\nГотово.");
  return true;
}
