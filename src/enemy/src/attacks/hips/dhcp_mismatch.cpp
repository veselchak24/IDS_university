#include "attacks/attacks.hpp"

#include "core/logging.hpp"
#include "detection/hips/arpTable.hpp"
#include "net/ipv4.hpp"
#include "packet/constants.hpp"
#include "packet/frames.hpp"

namespace {

using namespace enemy::packet;

std::uint64_t mac_to_u64(const std::uint8_t mac[6]) {
  std::uint64_t value = 0;
  for (int i = 0; i < 6; ++i) {
    value = (value << 8) | mac[i];
  }
  return value;
}

}  // namespace

void attack_hips_dhcp_mismatch(const EnemyOptions& opts, EnemyIdsLab& lab) {
  if (opts.gateway_ip.empty()) {
    enemy_log_line("hips-dhcp: укажите --gateway-ip / DHCP IP из baseline.json");
    return;
  }
  const std::uint32_t dhcp_ip = parse_ipv4_be(opts.gateway_ip);
  enemy_log() << "[hips-dhcp] MAC DHCP в «кэше ОС» ≠ baseline → локальный IDS "
                 "(rule_id hips_dhcp_arp_mismatch)\n";
  ArpTableEntry row{};
  row.ip = dhcp_ip;
  row.mac = mac_to_u64(kFakeMac);
  lab.set_arp_table({row});
  lab.advance_time_us(5'000'001);
  lab.feed_frame(build_arp_frame(kBroadcast, kFakeMac, dhcp_ip, dhcp_ip, kArpReply));
  lab.clear_arp_table();
}
