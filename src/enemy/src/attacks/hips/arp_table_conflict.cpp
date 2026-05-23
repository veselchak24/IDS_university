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

void attack_hips_arp_table(const EnemyOptions& opts, EnemyIdsLab& lab) {
  const std::string ip = opts.victim_ip.empty() ? opts.gateway_ip : opts.victim_ip;
  if (ip.empty()) {
    enemy_log_line("hips-arp-table: укажите --victim-ip или --gateway-ip");
    return;
  }
  const std::uint32_t vip = parse_ipv4_be(ip);
  enemy_log() << "[hips-arp-table] подмена ARP-кэша ОС для " << ip
              << " → локальный IDS (rule_id hips_arp_table_conflict)\n";
  ArpTableEntry a{};
  a.ip = vip;
  a.mac = mac_to_u64(kFakeMac);
  ArpTableEntry b{};
  b.ip = vip;
  b.mac = mac_to_u64(kFakeMac2);
  lab.set_arp_table({a, b});
  lab.advance_time_us(5'000'001);
  lab.feed_frame(build_arp_frame(kBroadcast, kFakeMac, vip, vip, kArpReply));
  lab.clear_arp_table();
}
