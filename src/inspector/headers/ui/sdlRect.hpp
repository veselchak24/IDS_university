#pragma once

#include <SDL.h>

namespace ui {

struct Rect {
  int x{};
  int y{};
  int w{};
  int h{};
  bool contains(int px, int py) const { return px >= x && px < x + w && py >= y && py < y + h; }
};

inline void fillRect(SDL_Renderer* renderer, const Rect& rect, SDL_Color color) {
  SDL_SetRenderDrawColor(renderer, color.r, color.g, color.b, color.a);
  SDL_Rect r{rect.x, rect.y, rect.w, rect.h};
  SDL_RenderFillRect(renderer, &r);
}

inline void drawOutline(SDL_Renderer* renderer, const Rect& rect, SDL_Color color) {
  SDL_SetRenderDrawColor(renderer, color.r, color.g, color.b, color.a);
  SDL_Rect r{rect.x, rect.y, rect.w, rect.h};
  SDL_RenderDrawRect(renderer, &r);
}

}  // namespace ui
