#include "attacks/attacks.hpp"

#include "core/logging.hpp"
#include "net/ipv4.hpp"
#include "packet/constants.hpp"
#include "packet/frames.hpp"

namespace {

using namespace enemy::packet;

// Учебный src MAC/IP (см. Packet/frames.cpp). IP 10.0.0.1 — не пересекается с port-scan (10.0.0.2)
constexpr std::uint8_t kLabSrcMac[6] = {0x02, 0x00, 0x00, 0x01, 0x00, 0x01};

}  // namespace

void attack_syn_flood(const EnemyOptions& opts, EnemyIdsLab& lab) {
  const std::uint32_t src = parse_ipv4_be("10.0.0.1");
  const std::uint32_t dst = parse_ipv4_be(opts.target);
  if (dst == 0) {
    enemy_log_line("Неверный --target");
    return;
  }
  enemy_log() << "[syn-flood] " << opts.count
              << " запросов на подключение → локальный IDS (rule_id syn_burst)\n";
  for (int i = 0; i < opts.count; ++i) {
    const std::uint16_t sport = static_cast<std::uint16_t>(40000 + i);
    lab.feed_frame(build_tcp_syn_frame(kLabSrcMac, kBroadcast, src, dst, sport, 80));
  }
  lab.advance_time_us(kLabWindowAdvanceUs);
}
