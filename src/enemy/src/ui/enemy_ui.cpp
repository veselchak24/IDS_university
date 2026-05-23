#define SDL_MAIN_HANDLED

#include "attacks/attack_catalog.hpp"
#include "core/api.hpp"
#include "ui/enemy_ui_strings.hpp"
#include "ui/sdlRect.hpp"
#include "ui/textRenderer.hpp"

#include <SDL.h>

#include <algorithm>
#include <iostream>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace {

using ui::Rect;
using ui::drawOutline;
using ui::fillRect;

constexpr int kLayoutW = 1180;
constexpr int kLayoutH = 720;
constexpr int kToolbarY = 56;
constexpr int kBtnH = 32;
constexpr int kPanelTop = 100;
constexpr int kStatusBarH = 36;
constexpr int kLogHeaderH = 28;
constexpr SDL_Color kBg{28, 22, 22, 255};
constexpr SDL_Color kPanel{48, 36, 36, 255};
constexpr SDL_Color kAccent{220, 90, 70, 255};
constexpr SDL_Color kText{240, 235, 230, 255};
constexpr SDL_Color kMuted{170, 150, 140, 255};
constexpr SDL_Color kOk{90, 200, 120, 255};
constexpr SDL_Color kDanger{240, 80, 80, 255};

struct ToolbarLayout {
  Rect btn_all_attacks;
  Rect btn_syn;
  Rect btn_scan;
  Rect btn_rst;
  Rect btn_arp_gw;
  Rect btn_arp_cf;
  Rect btn_run;
};

struct UiLayout {
  int w{kLayoutW};
  int h{kLayoutH};
  ToolbarLayout toolbar;
  Rect iface_panel;
  Rect log_panel;
  Rect status_bar;
  int iface_list_y{};
};

UiLayout make_layout(int w, int h) {
  UiLayout l{};
  l.w = w;
  l.h = h;
  int x = 12;
  auto& t = l.toolbar;
  t.btn_all_attacks = {x, kToolbarY, 88, kBtnH};
  x += 94;
  t.btn_syn = {x, kToolbarY, 96, kBtnH};
  x += 102;
  t.btn_scan = {x, kToolbarY, 100, kBtnH};
  x += 106;
  t.btn_rst = {x, kToolbarY, 96, kBtnH};
  x += 102;
  t.btn_arp_gw = {x, kToolbarY, 118, kBtnH};
  x += 124;
  t.btn_arp_cf = {x, kToolbarY, 108, kBtnH};
  t.btn_run = {w - 128, kToolbarY, 116, kBtnH};
  l.iface_panel = {12, kPanelTop, 340, h - kPanelTop - kStatusBarH};
  l.log_panel = {364, kPanelTop, w - 378, h - kPanelTop - kStatusBarH};
  l.status_bar = {0, h - kStatusBarH, w, kStatusBarH};
  l.iface_list_y = l.iface_panel.y + kLogHeaderH;
  return l;
}

void draw_btn(TextRenderer& text, SDL_Renderer* r, const Rect& rect, const std::string& label,
              bool active) {
  fillRect(r, rect, active ? kAccent : kPanel);
  drawOutline(r, rect, active ? kAccent : kMuted);
  text.draw(rect.x + 8, rect.y + 7, label, kText);
}

const EnemyAttackSpec* hit_attack_button(const ToolbarLayout& t, int px, int py) {
  if (t.btn_all_attacks.contains(px, py)) {
    return enemy_find_attack("all");
  }
  if (t.btn_syn.contains(px, py)) {
    return enemy_find_attack("syn-flood");
  }
  if (t.btn_scan.contains(px, py)) {
    return enemy_find_attack("port-scan");
  }
  if (t.btn_rst.contains(px, py)) {
    return enemy_find_attack("tcp-rst");
  }
  if (t.btn_arp_gw.contains(px, py)) {
    return enemy_find_attack("arp-gateway");
  }
  if (t.btn_arp_cf.contains(px, py)) {
    return enemy_find_attack("arp-conflict");
  }
  return nullptr;
}

}  // namespace

int enemy_run_ui() {
  if (SDL_Init(SDL_INIT_VIDEO | SDL_INIT_TIMER) != 0) {
    return 1;
  }

  SDL_SetHint(SDL_HINT_WINDOWS_DPI_AWARENESS, "permonitorv2");
  SDL_Window* window = SDL_CreateWindow(
      enemy_ui::Strings::kWindowTitle, SDL_WINDOWPOS_CENTERED, SDL_WINDOWPOS_CENTERED, kLayoutW,
      kLayoutH, SDL_WINDOW_SHOWN | SDL_WINDOW_RESIZABLE | SDL_WINDOW_ALLOW_HIGHDPI);
  if (!window) {
    SDL_Quit();
    return 1;
  }

  SDL_Renderer* renderer =
      SDL_CreateRenderer(window, -1, SDL_RENDERER_ACCELERATED | SDL_RENDERER_PRESENTVSYNC);
  if (!renderer) {
    SDL_DestroyWindow(window);
    SDL_Quit();
    return 1;
  }
  SDL_RenderSetLogicalSize(renderer, kLayoutW, kLayoutH);

  TextRenderer text;
  try {
    text.init(renderer);
    enemy_init_winsock();
  } catch (const std::exception& e) {
    std::cerr << e.what() << "\n";
    text.shutdown();
    SDL_DestroyRenderer(renderer);
    SDL_DestroyWindow(window);
    SDL_Quit();
    return 1;
  }

  const auto ifaces = enemy_list_interfaces();
  std::string attack = "all";
  std::string last_logged_attack;
  int selected_iface = 0;
  int iface_scroll = 0;
  int log_scroll = 0;
  std::vector<std::string> log_lines;
  std::string status = enemy_ui::Strings::kStatusIdle;
  bool running = true;
  bool busy = false;
  int layout_w = kLayoutW;
  int layout_h = kLayoutH;

  struct AttackRunJob {
    std::thread worker;
    std::mutex mu;
    bool done{false};
    bool ok{false};
    std::string runlog;
  };
  std::optional<AttackRunJob> attack_job;

  auto push_log = [&](const std::string& line) {
    log_lines.push_back(line);
    if (log_lines.size() > 200) {
      log_lines.erase(log_lines.begin(), log_lines.begin() + 40);
    }
  };

  bool journal_seeded = false;
  auto select_attack = [&](const std::string& id) {
    const bool type_changed = journal_seeded && id != last_logged_attack;
    journal_seeded = true;
    attack = id;
    status = std::string("Выбрано: ") + enemy_attack_title(id);
    if (id != last_logged_attack) {
      if (type_changed) {
        log_lines.clear();
      }
      push_log("— " + enemy_attack_title(id) + " —");
      push_log(enemy_attack_journal_hint(id));
      last_logged_attack = id;
    }
    log_scroll = 0;
  };

  push_log(enemy_ui::Strings::kLogIntro);
  select_attack(attack);

  while (running) {
    if (attack_job) {
      bool finished = false;
      bool ok = false;
      std::string runlog;
      {
        std::lock_guard lock(attack_job->mu);
        finished = attack_job->done;
        if (finished) {
          ok = attack_job->ok;
          runlog = attack_job->runlog;
        }
      }
      if (finished) {
        if (attack_job->worker.joinable()) {
          attack_job->worker.join();
        }
        std::istringstream run_lines(runlog);
        for (std::string line; std::getline(run_lines, line);) {
          if (!line.empty()) {
            push_log(line);
          }
        }
        push_log(ok ? "Готово" : "Ошибка");
        status = ok ? "Готово — смотрите «Предупреждения» в ids.exe" : "Ошибка запуска";
        log_scroll = 0;
        attack_job.reset();
        busy = false;
      }
    }

    const UiLayout layout = make_layout(layout_w, layout_h);
    SDL_Event event{};
    while (SDL_PollEvent(&event)) {
      if (event.type == SDL_QUIT) {
        running = false;
      } else if (event.type == SDL_KEYDOWN && event.key.keysym.sym == SDLK_ESCAPE) {
        running = false;
      } else if (event.type == SDL_WINDOWEVENT &&
                 event.window.event == SDL_WINDOWEVENT_SIZE_CHANGED) {
        layout_w = std::max(900, event.window.data1);
        layout_h = std::max(600, event.window.data2);
        SDL_RenderSetLogicalSize(renderer, layout_w, layout_h);
      } else if (event.type == SDL_MOUSEWHEEL) {
        if (event.wheel.y > 0) {
          iface_scroll = std::max(0, iface_scroll - 1);
          log_scroll = std::max(0, log_scroll - 1);
        } else if (event.wheel.y < 0) {
          iface_scroll += 1;
          log_scroll += 1;
        }
      } else if (!busy && event.type == SDL_MOUSEBUTTONDOWN &&
                 event.button.button == SDL_BUTTON_LEFT) {
        float mx = static_cast<float>(event.button.x);
        float my = static_cast<float>(event.button.y);
        SDL_RenderWindowToLogical(renderer, event.button.x, event.button.y, &mx, &my);
        const int px = static_cast<int>(mx);
        const int py = static_cast<int>(my);

        if (const EnemyAttackSpec* spec = hit_attack_button(layout.toolbar, px, py)) {
          select_attack(spec->id);
        } else if (layout.toolbar.btn_run.contains(px, py) && !attack_job) {
          EnemyOptions opts{};
          opts.attack = attack;
          opts.iface_index = selected_iface;
          if (!ifaces.empty() && selected_iface >= 0 &&
              static_cast<std::size_t>(selected_iface) < ifaces.size()) {
            opts.iface = ifaces[static_cast<std::size_t>(selected_iface)].name;
          }
          push_log("");
          push_log("▶ Запуск: " + enemy_attack_title(attack));
          log_scroll = 0;
          status = std::string("Выполняется: ") + enemy_attack_title(attack) + "…";
          busy = true;

          attack_job.emplace();
          AttackRunJob* job_ptr = &*attack_job;
          job_ptr->worker = std::thread([opts, job_ptr]() {
            std::ostringstream runlog;
            const bool ok = enemy_run(opts, &runlog);
            std::lock_guard lock(job_ptr->mu);
            job_ptr->ok = ok;
            job_ptr->runlog = runlog.str();
            job_ptr->done = true;
          });
        } else if (layout.iface_panel.contains(px, py) && py >= layout.iface_list_y) {
          const int row = (py - layout.iface_list_y) / 48 + iface_scroll;
          if (row >= 0 && row < static_cast<int>(ifaces.size())) {
            selected_iface = row;
            status = std::string("Адаптер: ") +
                     ifaces[static_cast<std::size_t>(selected_iface)].description;
          }
        }
      }
    }

    SDL_SetRenderDrawColor(renderer, kBg.r, kBg.g, kBg.b, kBg.a);
    SDL_RenderClear(renderer);

    text.draw(12, 16, enemy_ui::Strings::kTitle, kText);
    text.draw(12, 34, enemy_ui::Strings::kSubtitle, kMuted);

    const auto draw_attack_btn = [&](const Rect& rect, const char* id) {
      const EnemyAttackSpec* spec = enemy_find_attack(id);
      draw_btn(text, renderer, rect, spec ? spec->button_label : id, attack == id);
    };
    draw_attack_btn(layout.toolbar.btn_all_attacks, "all");
    draw_attack_btn(layout.toolbar.btn_syn, "syn-flood");
    draw_attack_btn(layout.toolbar.btn_scan, "port-scan");
    draw_attack_btn(layout.toolbar.btn_rst, "tcp-rst");
    draw_attack_btn(layout.toolbar.btn_arp_gw, "arp-gateway");
    draw_attack_btn(layout.toolbar.btn_arp_cf, "arp-conflict");
    draw_btn(text, renderer, layout.toolbar.btn_run,
             busy ? enemy_ui::Strings::kRunning : enemy_ui::Strings::kRun, false);

    fillRect(renderer, layout.iface_panel, kPanel);
    fillRect(renderer, layout.log_panel, kPanel);
    drawOutline(renderer, layout.iface_panel, kMuted);
    drawOutline(renderer, layout.log_panel, kMuted);
    text.draw(layout.iface_panel.x + 10, layout.iface_panel.y + 6, enemy_ui::Strings::kIfaces,
              kText);
    text.draw(layout.log_panel.x + 10, layout.log_panel.y + 6, enemy_ui::Strings::kJournal, kText);

    int y = layout.iface_list_y;
    for (int i = iface_scroll; i < static_cast<int>(ifaces.size()) &&
                               y < layout.iface_panel.y + layout.iface_panel.h - 8;
         ++i) {
      const bool sel = i == selected_iface;
      Rect row{layout.iface_panel.x + 6, y, layout.iface_panel.w - 12, 42};
      fillRect(renderer, row, sel ? SDL_Color{90, 50, 50, 255} : SDL_Color{58, 42, 42, 255});
      text.draw(row.x + 6, row.y + 4,
                std::to_string(i) + ". " + ifaces[static_cast<std::size_t>(i)].description, kText);
      y += 48;
    }

    y = layout.log_panel.y + kLogHeaderH;
    constexpr int kVisibleLogLines = 14;
    const int total = static_cast<int>(log_lines.size());
    const int max_scroll = std::max(0, total - kVisibleLogLines);
    const int scroll = std::min(log_scroll, max_scroll);
    const int start = std::max(0, total - kVisibleLogLines - scroll);
    for (int i = start; i < total && y < layout.log_panel.y + layout.log_panel.h - 6; ++i) {
      text.draw(layout.log_panel.x + 8, y, log_lines[static_cast<std::size_t>(i)], kMuted);
      y += 18;
    }

    fillRect(renderer, layout.status_bar, kPanel);
    text.draw(12, layout.status_bar.y + 10, status, busy ? kDanger : kOk);

    SDL_RenderPresent(renderer);
    SDL_Delay(16);
  }

  if (attack_job && attack_job->worker.joinable()) {
    attack_job->worker.join();
  }

  enemy_cleanup_winsock();
  text.shutdown();
  SDL_DestroyRenderer(renderer);
  SDL_DestroyWindow(window);
  SDL_Quit();
  return 0;
}
