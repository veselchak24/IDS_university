#define SDL_MAIN_HANDLED

#include "ui/sdlUi.hpp"

#include "app/idsController.hpp"
#include "ui/alertFormat.hpp"
#include "ui/idsUiStrings.hpp"
#include "ui/sdlRect.hpp"
#include "ui/textRenderer.hpp"

#include <SDL.h>

#include <algorithm>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace {

using ui::Rect;
using ui::drawOutline;
using ui::fillRect;

constexpr int kLayoutW = 1280;
constexpr int kLayoutH = 800;
constexpr int kToolbarY = 70;
constexpr int kBtnH = 34;
constexpr int kPanelTop = 120;
constexpr int kStatusBarH = 36;
constexpr int kIfaceListHeaderH = 36;
constexpr int kIfaceRowStep = 56;
constexpr int kIfaceRowH = 50;
constexpr int kTracePanelH = 128;
constexpr int kTraceLineStep = 16;
constexpr SDL_Color kBg{24, 28, 36, 255};
constexpr SDL_Color kPanel{35, 42, 54, 255};
constexpr SDL_Color kAccent{66, 135, 245, 255};
constexpr SDL_Color kText{230, 235, 245, 255};
constexpr SDL_Color kMuted{150, 160, 175, 255};
constexpr SDL_Color kOk{80, 200, 120, 255};

using UiAlertLine = FormattedAlert;

struct UiLayout {
  int w{kLayoutW};
  int h{kLayoutH};
  Rect btn_nids;
  Rect btn_hips;
  Rect btn_all;
  Rect btn_start;
  Rect btn_stop;
  Rect btn_clear_journal;
  Rect iface_panel;
  Rect alert_panel;
  Rect trace_panel;
  Rect status_bar;
  bool show_trace{false};
  int iface_list_y{};
};

UiLayout makeLayout(int w, int h, bool show_trace) {
  UiLayout layout{};
  layout.w = w;
  layout.h = h;
  layout.show_trace = show_trace;
  layout.btn_nids = {20, kToolbarY, 90, kBtnH};
  layout.btn_hips = {120, kToolbarY, 90, kBtnH};
  layout.btn_all = {220, kToolbarY, 90, kBtnH};
  layout.btn_start = {360, kToolbarY, 120, kBtnH};
  layout.btn_stop = {490, kToolbarY, 120, kBtnH};
  layout.btn_clear_journal = {620, kToolbarY, 120, kBtnH};
  const int trace_h = show_trace ? kTracePanelH : 0;
  const int right_h = h - kPanelTop - kStatusBarH - trace_h;
  layout.iface_panel = {20, kPanelTop, 420, h - kPanelTop - kStatusBarH};
  layout.alert_panel = {460, kPanelTop, w - 480, right_h};
  if (show_trace) {
    layout.trace_panel = {460, kPanelTop + right_h, w - 480, trace_h};
  }
  layout.status_bar = {0, h - kStatusBarH, w, kStatusBarH};
  layout.iface_list_y = layout.iface_panel.y + kIfaceListHeaderH;
  return layout;
}

bool handleUiClick(const UiLayout& layout, int mx, int my, std::string& mode, IdsController& controller,
                     int& iface_scroll, std::vector<UiAlertLine>& alert_lines,
                     std::vector<std::string>& trace_lines, int& alert_scroll) {
  if (layout.btn_nids.contains(mx, my)) {
    mode = "nids";
    controller.setMode(mode);
    return true;
  }
  if (layout.btn_hips.contains(mx, my)) {
    mode = "hips";
    controller.setMode(mode);
    return true;
  }
  if (layout.btn_all.contains(mx, my)) {
    mode = "all";
    controller.setMode(mode);
    return true;
  }
  if (layout.btn_start.contains(mx, my) && !controller.isCapturing()) {
    try {
      controller.startCapture();
    } catch (const std::exception& e) {
      controller.setStatusMessage(e.what());
    }
    return true;
  }
  if (layout.btn_stop.contains(mx, my) && controller.isCapturing()) {
    controller.stopCapture();
    return true;
  }
  if (layout.btn_clear_journal.contains(mx, my)) {
    alert_lines.clear();
    trace_lines.clear();
    alert_scroll = 0;
    return true;
  }
  if (layout.iface_panel.contains(mx, my) && my >= layout.iface_list_y) {
    const int row = (my - layout.iface_list_y) / kIfaceRowStep + iface_scroll;
    if (row >= 0 && static_cast<std::size_t>(row) < controller.interfaces().size()) {
      controller.setSelectedInterface(static_cast<std::size_t>(row));
    }
    return true;
  }
  return false;
}

void drawButton(TextRenderer& text, SDL_Renderer* renderer, const Rect& rect, const std::string& label,
                 bool active, bool enabled) {
  fillRect(renderer, rect, active ? kAccent : kPanel);
  drawOutline(renderer, rect, active ? kAccent : kMuted);
  const SDL_Color color = enabled ? kText : kMuted;
  text.draw(rect.x + 12, rect.y + 8, label, color);
}

void renderUi(const UiLayout& layout, SDL_Renderer* renderer, TextRenderer& text,
               const IdsController& controller, const std::string& mode,
               const IdsControllerState& state, const std::vector<UiAlertLine>& alert_lines,
               const std::vector<std::string>& trace_lines, int iface_scroll, int alert_scroll) {
  SDL_SetRenderDrawColor(renderer, kBg.r, kBg.g, kBg.b, kBg.a);
  SDL_RenderClear(renderer);

  text.draw(20, 20, ids_ui::Strings::kTitle, kText);
  text.draw(20, 44, ids_ui::Strings::kSubtitle, kMuted);

  drawButton(text, renderer, layout.btn_nids, ids_ui::Strings::kModeNetwork, mode == "nids",
              !state.capturing);
  drawButton(text, renderer, layout.btn_hips, ids_ui::Strings::kModeHost, mode == "hips",
              !state.capturing);
  drawButton(text, renderer, layout.btn_all, ids_ui::Strings::kModeAll, mode == "all",
              !state.capturing);
  drawButton(text, renderer, layout.btn_start, ids_ui::Strings::kStart, false, !state.capturing);
  drawButton(text, renderer, layout.btn_stop, ids_ui::Strings::kStop, state.capturing,
              state.capturing);
  drawButton(text, renderer, layout.btn_clear_journal, ids_ui::Strings::kClearJournal, false, true);

  fillRect(renderer, layout.iface_panel, kPanel);
  fillRect(renderer, layout.alert_panel, kPanel);
  drawOutline(renderer, layout.iface_panel, kMuted);
  drawOutline(renderer, layout.alert_panel, kMuted);
  if (layout.show_trace) {
    fillRect(renderer, layout.trace_panel, kPanel);
    drawOutline(renderer, layout.trace_panel, kMuted);
  }

  text.draw(layout.iface_panel.x + 12, layout.iface_panel.y + 8, ids_ui::Strings::kIfaces, kText);
  text.draw(layout.alert_panel.x + 12, layout.alert_panel.y + 8, ids_ui::Strings::kAlerts, kText);
  if (layout.show_trace) {
    text.draw(layout.trace_panel.x + 12, layout.trace_panel.y + 6, ids_ui::Strings::kTrace, kMuted);
  }

  const auto& ifaces = controller.interfaces();
  int y = layout.iface_list_y;
  for (std::size_t i = static_cast<std::size_t>(iface_scroll);
       i < ifaces.size() && y + kIfaceRowH <= layout.iface_panel.y + layout.iface_panel.h - 8; ++i) {
    const bool selected = i == controller.selectedInterface();
    const Rect row{layout.iface_panel.x + 8, y, layout.iface_panel.w - 16, kIfaceRowH};
    fillRect(renderer, row, selected ? SDL_Color{50, 70, 110, 255} : SDL_Color{45, 52, 64, 255});
    drawOutline(renderer, row, selected ? kAccent : kPanel);
    std::string label = std::to_string(i) + ". " + ifaces[i].description;
    if (ifaces[i].is_loopback) {
      label += " [LOOPBACK]";
    }
    text.draw(row.x + 8, row.y + 6, label, kText);
    std::string addr;
    if (!ifaces[i].addresses.empty()) {
      addr = ifaces[i].addresses.front();
    }
    text.draw(row.x + 8, row.y + 26, addr.empty() ? ifaces[i].name : addr, kMuted);
    y += kIfaceRowStep;
  }

  y = layout.alert_panel.y + kIfaceListHeaderH;
  const int visible = static_cast<int>(alert_lines.size());
  const int alert_rows =
      layout.show_trace ? 6 : 12;
  const int start = std::max(0, visible - alert_rows - alert_scroll);
  for (int i = start; i < visible && y < layout.alert_panel.y + layout.alert_panel.h - 10; ++i) {
    text.drawWrapped(layout.alert_panel.x + 10, y, layout.alert_panel.w - 20,
                      alert_lines[static_cast<std::size_t>(i)].text,
                      alert_lines[static_cast<std::size_t>(i)].color);
    y += 52;
  }

  if (layout.show_trace) {
    int ty = layout.trace_panel.y + 26;
    const int max_lines =
        (layout.trace_panel.h - 30) / kTraceLineStep;
    const int tvisible = static_cast<int>(trace_lines.size());
    const int tstart = std::max(0, tvisible - max_lines);
    for (int i = tstart; i < tvisible && ty < layout.trace_panel.y + layout.trace_panel.h - 6; ++i) {
      text.draw(layout.trace_panel.x + 10, ty, trace_lines[static_cast<std::size_t>(i)], kMuted);
      ty += kTraceLineStep;
    }
    if (trace_lines.empty() && state.capturing) {
      text.draw(layout.trace_panel.x + 10, ty, "Ожидание TCP / ARP…", kMuted);
    }
  }

  std::ostringstream status;
  status << state.status_message << " | пакетов: " << state.packet_count << " | адаптер: "
         << state.active_iface << " | предупреждений: " << alert_lines.size();
  fillRect(renderer, layout.status_bar, kPanel);
  text.draw(16, layout.status_bar.y + 10, status.str(), state.capturing ? kOk : kMuted);
}

}  // namespace

int runSdlUi(const CliOptions& opts) {
  if (SDL_Init(SDL_INIT_VIDEO | SDL_INIT_TIMER) != 0) {
    std::cerr << "Ошибка SDL_Init: " << SDL_GetError() << "\n";
    return 1;
  }

  SDL_SetHint(SDL_HINT_WINDOWS_DPI_AWARENESS, "permonitorv2");

  SDL_Window* window =
      SDL_CreateWindow(ids_ui::Strings::kWindowTitle, SDL_WINDOWPOS_CENTERED, SDL_WINDOWPOS_CENTERED,
                       kLayoutW, kLayoutH,
                       SDL_WINDOW_SHOWN | SDL_WINDOW_RESIZABLE | SDL_WINDOW_ALLOW_HIGHDPI);
  if (window == nullptr) {
    std::cerr << "Ошибка SDL_CreateWindow: " << SDL_GetError() << "\n";
    SDL_Quit();
    return 1;
  }

  SDL_Renderer* renderer =
      SDL_CreateRenderer(window, -1, SDL_RENDERER_ACCELERATED | SDL_RENDERER_PRESENTVSYNC);
  if (renderer == nullptr) {
    std::cerr << "Ошибка SDL_CreateRenderer: " << SDL_GetError() << "\n";
    SDL_DestroyWindow(window);
    SDL_Quit();
    return 1;
  }
  SDL_RenderSetLogicalSize(renderer, kLayoutW, kLayoutH);
  SDL_RenderSetIntegerScale(renderer, SDL_FALSE);

  TextRenderer text;
  try {
    text.init(renderer);
  } catch (const std::exception& e) {
    std::cerr << "Ошибка шрифта: " << e.what() << "\n";
    SDL_DestroyRenderer(renderer);
    SDL_DestroyWindow(window);
    SDL_Quit();
    return 1;
  }

  IdsController controller;
  try {
    controller.initialize(opts);
  } catch (const std::exception& e) {
    std::cerr << e.what() << "\n";
    text.shutdown();
    SDL_DestroyRenderer(renderer);
    SDL_DestroyWindow(window);
    SDL_Quit();
    return 1;
  }

  std::string mode = controller.mode();
  std::vector<UiAlertLine> alert_lines;
  std::vector<std::string> trace_lines;
  int iface_scroll = 0;
  int alert_scroll = 0;
  int layout_w = kLayoutW;
  int layout_h = kLayoutH;
  bool running = true;

  while (running) {
    const UiLayout layout = makeLayout(layout_w, layout_h, controller.packetTraceEnabled());
    SDL_Event event{};
    while (SDL_PollEvent(&event)) {
      if (event.type == SDL_QUIT) {
        running = false;
      } else if (event.type == SDL_WINDOWEVENT &&
                 event.window.event == SDL_WINDOWEVENT_SIZE_CHANGED) {
        layout_w = event.window.data1;
        layout_h = event.window.data2;
        if (layout_w < 640) {
          layout_w = 640;
        }
        if (layout_h < 480) {
          layout_h = 480;
        }
        SDL_RenderSetLogicalSize(renderer, layout_w, layout_h);
      } else if (event.type == SDL_KEYDOWN && event.key.keysym.sym == SDLK_ESCAPE) {
        running = false;
      } else if (event.type == SDL_MOUSEWHEEL) {
        if (event.wheel.y > 0) {
          iface_scroll = std::max(0, iface_scroll - 1);
          alert_scroll = std::max(0, alert_scroll - 1);
        } else if (event.wheel.y < 0) {
          iface_scroll += 1;
          alert_scroll += 1;
        }
      } else if (event.type == SDL_MOUSEBUTTONDOWN && event.button.button == SDL_BUTTON_LEFT) {
        float mx = static_cast<float>(event.button.x);
        float my = static_cast<float>(event.button.y);
        SDL_RenderWindowToLogical(renderer, event.button.x, event.button.y, &mx, &my);
        handleUiClick(layout, static_cast<int>(mx), static_cast<int>(my), mode, controller,
                        iface_scroll, alert_lines, trace_lines, alert_scroll);
      }
    }

    for (const auto& alert : controller.pollAlerts()) {
      alert_lines.push_back(formatAlert(alert));
      if (alert_lines.size() > 300) {
        alert_lines.erase(alert_lines.begin(), alert_lines.begin() + 50);
      }
    }

    if (controller.packetTraceEnabled()) {
      for (auto& line : controller.pollTraceLines()) {
        if (line.rfind("[trace] ", 0) == 0) {
          line.erase(0, 8);
        }
        trace_lines.push_back(std::move(line));
        if (trace_lines.size() > 80) {
          trace_lines.erase(trace_lines.begin(), trace_lines.begin() + 20);
        }
      }
    }

    const IdsControllerState state = controller.snapshotState();
    renderUi(layout, renderer, text, controller, mode, state, alert_lines, trace_lines,
              iface_scroll, alert_scroll);
    SDL_RenderPresent(renderer);
    SDL_Delay(16);
  }

  controller.stopCapture();
  text.shutdown();
  SDL_DestroyRenderer(renderer);
  SDL_DestroyWindow(window);
  SDL_Quit();
  return 0;
}
