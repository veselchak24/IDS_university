#pragma once

#include <SDL.h>
#include <SDL_ttf.h>

#include <string>

struct TextRenderer {
  SDL_Renderer* renderer{nullptr};
  TTF_Font* font{nullptr};
  int line_height{18};

  void init(SDL_Renderer* renderer);
  void shutdown();
  void draw(int x, int y, const std::string& text, SDL_Color color) const;
  void drawWrapped(int x, int y, int maxWidth, const std::string& text, SDL_Color color) const;
};
