#pragma once

#include <SDL.h>

#include <string>

namespace ids_ui {

struct Strings {
  static constexpr const char* kWindowTitle = "Обнаружение вторжений";
  static constexpr const char* kTitle = "Система обнаружения вторжений";
  static constexpr const char* kSubtitle =
      "Npcap Loopback — для ids_enemy; WAN/Wi‑Fi — живой трафик. Сначала «Старт», потом enemy.";
  static constexpr const char* kModeNetwork = "Сеть";
  static constexpr const char* kModeHost = "Хост";
  static constexpr const char* kModeAll = "Все";
  static constexpr const char* kStart = "Старт";
  static constexpr const char* kStop = "Стоп";
  static constexpr const char* kIfaces = "Адаптеры";
  static constexpr const char* kAlerts = "Предупреждения";
  static constexpr const char* kClearJournal = "Очистить";
  static constexpr const char* kTrace = "Захват (TCP / ARP)";
};

inline std::string severityLabel(const std::string& severity) {
  if (severity == "critical") {
    return "критический";
  }
  if (severity == "high") {
    return "высокий";
  }
  if (severity == "medium") {
    return "средний";
  }
  if (severity == "low") {
    return "низкий";
  }
  if (severity == "info") {
    return "информация";
  }
  return severity;
}

inline SDL_Color severityColor(const std::string& severity) {
  constexpr SDL_Color kText{230, 235, 245, 255};
  constexpr SDL_Color kMuted{150, 160, 175, 255};
  constexpr SDL_Color kDanger{220, 80, 80, 255};
  constexpr SDL_Color kWarn{240, 180, 50, 255};
  if (severity == "critical" || severity == "high") {
    return kDanger;
  }
  if (severity == "medium") {
    return kWarn;
  }
  if (severity == "info") {
    return kMuted;
  }
  return kText;
}

}  // namespace ids_ui
