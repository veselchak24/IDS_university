#include "attacks/attacks.hpp"

#include "core/logging.hpp"
#include "net/ipv4.hpp"
#include "packet/constants.hpp"
#include "packet/frames.hpp"

namespace {

using namespace enemy::packet;

}  // namespace

bool attack_arp_conflict(const EnemyOptions& opts, EnemyIdsLab& lab) {
  const std::string ip = opts.victim_ip.empty() ? opts.gateway_ip : opts.victim_ip;
  if (ip.empty()) {
    enemy_log_line("arp-conflict: укажите --victim-ip или --gateway-ip");
    return false;
  }
  const std::uint32_t vip = parse_ipv4_be(ip);
  enemy_log() << "[arp-conflict] IP " << ip
              << " два MAC → локальный IDS (rule_id arp_ip_mac_conflict)\n";
  lab.feed_frame(build_arp_frame(kBroadcast, kFakeMac, vip, vip, kArpReply));
  lab.feed_frame(build_arp_frame(kBroadcast, kFakeMac2, vip, vip, kArpReply));
  return true;
}
