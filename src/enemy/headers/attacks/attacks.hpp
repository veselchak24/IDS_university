#pragma once

#include "core/options.hpp"
#include "lab/enemy_lab.hpp"

void attack_syn_flood(const EnemyOptions& opts, EnemyIdsLab& lab);
void attack_port_scan(const EnemyOptions& opts, EnemyIdsLab& lab);
bool attack_tcp_rst(const EnemyOptions& opts, EnemyIdsLab& lab);
bool attack_arp_gateway(const EnemyOptions& opts, EnemyIdsLab& lab);
bool attack_arp_conflict(const EnemyOptions& opts, EnemyIdsLab& lab);
void attack_hips_arp_table(const EnemyOptions& opts, EnemyIdsLab& lab);
void attack_hips_dhcp_mismatch(const EnemyOptions& opts, EnemyIdsLab& lab);
bool attack_all(const EnemyOptions& opts, EnemyIdsLab& lab);
