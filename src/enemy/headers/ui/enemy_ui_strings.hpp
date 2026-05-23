#pragma once

namespace enemy_ui {

struct Strings {
  static constexpr const char* kWindowTitle = "Генератор сетевых сценариев";
  static constexpr const char* kTitle = "Сценарии для проверки IDS";
  static constexpr const char* kSubtitle =
      "1) Старт в ids.exe  2) Запуск здесь — кадры уйдут в IDS по каналу LabFeed";
  static constexpr const char* kRun = "Запуск";
  static constexpr const char* kRunning = "…";
  static constexpr const char* kIfaces = "Адаптеры";
  static constexpr const char* kJournal = "Журнал";
  static constexpr const char* kStatusIdle = "Выберите сценарий и нажмите «Запуск»";
  static constexpr const char* kLogIntro =
      "Без «Старт» в IDS — алерты только здесь [IDS локально]. С IDS — в панели «Предупреждения».";
};

}  // namespace enemy_ui
