#include "attacks/attacks.hpp"

#include "core/logging.hpp"
#include "net/ipv4.hpp"
#include "packet/constants.hpp"
#include "packet/frames.hpp"

namespace {

using namespace enemy::packet;

// Отдельный src от syn-flood. Dport 1..port_count — уникальные порты для tcp_port_scan
constexpr std::uint8_t kLabSrcMac[6] = {0x02, 0x00, 0x00, 0x01, 0x00, 0x02};

}  // namespace

void attack_port_scan(const EnemyOptions& opts, EnemyIdsLab& lab) {
  const std::uint32_t src = parse_ipv4_be("10.0.0.2");
  const std::uint32_t dst = parse_ipv4_be(opts.target);
  if (dst == 0) {
    enemy_log_line("Неверный --target");
    return;
  }
  enemy_log() << "[port-scan] " << opts.port_count
              << " запросов на подключение (разные порты) → локальный IDS (rule_id tcp_port_scan)\n";
  for (int p = 1; p <= opts.port_count; ++p) {
    lab.feed_frame(
        build_tcp_syn_frame(kLabSrcMac, kBroadcast, src, dst, 50000, static_cast<std::uint16_t>(p)));
  }
  lab.advance_time_us(kLabWindowAdvanceUs);
}
