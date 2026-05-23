#include "attacks/attacks.hpp"

#include "core/logging.hpp"
#include "net/ipv4.hpp"
#include "packet/constants.hpp"
#include "packet/frames.hpp"

namespace {

using namespace enemy::packet;

}  // namespace

bool attack_tcp_rst(const EnemyOptions& opts, EnemyIdsLab& lab) {
  const std::uint32_t src_ip = parse_ipv4_be(opts.spoof_src);
  const std::uint32_t dst_ip = parse_ipv4_be(opts.target);
  if (dst_ip == 0) {
    enemy_log_line("Неверный --target");
    return false;
  }
  enemy_log() << "[tcp-rst] RST " << opts.spoof_src << " -> " << opts.target
              << " → локальный IDS (rule_id rst_unknown_ip)\n";
  lab.feed_frame(build_tcp_rst_frame(kFakeMac, kBroadcast, src_ip, dst_ip, 44444, 80));
  lab.advance_time_us(kLabWindowAdvanceUs);
  return true;
}
