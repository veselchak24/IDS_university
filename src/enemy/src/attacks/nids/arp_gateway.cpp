#include "attacks/attacks.hpp"

#include "core/logging.hpp"
#include "net/ipv4.hpp"
#include "packet/constants.hpp"
#include "packet/frames.hpp"

namespace {

using namespace enemy::packet;

// «Легитимный» MAC шлюза в lab, затем подмена kFakeMac (build_arp_frame, opcode reply)
constexpr std::uint8_t kGatewayLearnMac[6] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x01};

}  // namespace

bool attack_arp_gateway(const EnemyOptions& opts, EnemyIdsLab& lab) {
  if (opts.gateway_ip.empty()) {
    enemy_log_line("arp-gateway: укажите --gateway-ip (как в config/baseline.json)");
    return false;
  }
  const std::uint32_t gw = parse_ipv4_be(opts.gateway_ip);
  enemy_log() << "[arp-gateway] смена MAC шлюза " << opts.gateway_ip
              << " → локальный IDS (rule_id arp_gateway_spoof)\n";
  lab.feed_frame(build_arp_frame(kBroadcast, kGatewayLearnMac, gw, gw, kArpReply));
  lab.feed_frame(build_arp_frame(kBroadcast, kFakeMac, gw, gw, kArpReply));
  return true;
}
