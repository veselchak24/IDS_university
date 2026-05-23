#include "core/api.hpp"

#include "attacks/attacks.hpp"
#include "core/logging.hpp"
#include "lab/enemy_lab.hpp"
#include "net/iface.hpp"

bool enemy_run(EnemyOptions opts, std::ostream* log) {
  EnemyLogScope scope(log);

  fill_target_defaults(opts);

  EnemyIdsLab lab;
  try {
    lab.init(opts);
  } catch (const std::exception& e) {
    enemy_log() << "IDS lab: " << e.what() << '\n';
    return false;
  }
  lab.try_connect_ids();

  if (opts.attack == "syn-flood") {
    attack_syn_flood(opts, lab);
    return true;
  }
  if (opts.attack == "port-scan") {
    attack_port_scan(opts, lab);
    return true;
  }
  if (opts.attack == "tcp-rst") {
    return attack_tcp_rst(opts, lab);
  }
  if (opts.attack == "arp-gateway") {
    return attack_arp_gateway(opts, lab);
  }
  if (opts.attack == "arp-conflict") {
    return attack_arp_conflict(opts, lab);
  }
  if (opts.attack == "hips-arp-table") {
    attack_hips_arp_table(opts, lab);
    return true;
  }
  if (opts.attack == "hips-dhcp") {
    attack_hips_dhcp_mismatch(opts, lab);
    return true;
  }
  if (opts.attack == "all") {
    return attack_all(opts, lab);
  }

  enemy_log() << "Неизвестная атака: " << opts.attack << '\n';
  return false;
}
