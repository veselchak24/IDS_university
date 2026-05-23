#include "attacks/attack_catalog.hpp"

#include <algorithm>

namespace {

const std::vector<EnemyAttackSpec> kCatalog = {
    {"all",
     "Все сценарии",
     "Все сценарии подряд",
     "NIDS + HIPS: локальная подача кадров в ids (без сети)."},
    {"syn-flood",
     "Шторм подключений",
     "Шторм подключений",
     "Много запросов на подключение к --target → rule_id syn_burst."},
    {"port-scan",
     "Скан портов",
     "Скан портов",
     "Запросы на подключение к портам 1..N → rule_id tcp_port_scan."},
    {"tcp-rst",
     "TCP RST",
     "Поддельный RST",
     "RST-кадр с --spoof-src → rule_id rst_unknown_ip."},
    {"arp-gateway",
     "ARP шлюз",
     "Подмена MAC шлюза",
     "Два ARP Reply на IP шлюза → rule_id arp_gateway_spoof (baseline gateway_ip)."},
    {"arp-conflict",
     "ARP конфликт",
     "Конфликт IP/MAC",
     "Два MAC на один IP в трафике → rule_id arp_ip_mac_conflict."},
    {"hips-arp-table",
     "HIPS ARP-кэш",
     "Конфликт в кэше ОС",
     "Подмена таблицы ARP для HIPS → rule_id hips_arp_table_conflict."},
    {"hips-dhcp",
     "HIPS DHCP MAC",
     "MAC ≠ baseline",
     "Неверный MAC DHCP в «кэше ОС» → rule_id hips_dhcp_arp_mismatch."},
};

}  // namespace

const std::vector<EnemyAttackSpec>& enemy_attack_catalog() { return kCatalog; }

const EnemyAttackSpec* enemy_find_attack(const std::string& id) {
  const auto it = std::find_if(kCatalog.begin(), kCatalog.end(),
                               [&](const EnemyAttackSpec& s) { return s.id == id; });
  return it != kCatalog.end() ? &(*it) : nullptr;
}

std::string enemy_attack_title(const std::string& id) {
  const EnemyAttackSpec* spec = enemy_find_attack(id);
  return spec ? spec->title : id;
}

std::string enemy_attack_journal_hint(const std::string& id) {
  const EnemyAttackSpec* spec = enemy_find_attack(id);
  return spec ? spec->journal_hint : "Неизвестный сценарий.";
}
