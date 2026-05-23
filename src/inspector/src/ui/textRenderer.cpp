#include "ui/textRenderer.hpp"

#include "core/idsException.hpp"

#include <SDL_ttf.h>

namespace {

const char* kFontCandidates[] = {
    "C:\\Windows\\Fonts\\segoeui.ttf",
    "C:\\Windows\\Fonts\\arial.ttf",
    "C:\\Windows\\Fonts\\consola.ttf",
    nullptr,
};

}  // namespace

void TextRenderer::init(SDL_Renderer* renderer_in) {
  renderer = renderer_in;
  if (TTF_Init() != 0) {
    throw IdsException(TTF_GetError());
  }
  for (const char** path = kFontCandidates; *path != nullptr; ++path) {
    font = TTF_OpenFont(*path, 16);
    if (font != nullptr) {
      line_height = TTF_FontHeight(font);
      return;
    }
  }
  throw IdsException("Системный шрифт TTF не найден");
}

void TextRenderer::shutdown() {
  if (font != nullptr) {
    TTF_CloseFont(font);
    font = nullptr;
  }
  TTF_Quit();
}

void TextRenderer::draw(int x, int y, const std::string& text, SDL_Color color) const {
  if (font == nullptr || text.empty()) {
    return;
  }
  SDL_Surface* surface = TTF_RenderUTF8_Blended(font, text.c_str(), color);
  if (surface == nullptr) {
    return;
  }
  SDL_Texture* texture = SDL_CreateTextureFromSurface(renderer, surface);
  SDL_FreeSurface(surface);
  if (texture == nullptr) {
    return;
  }
  SDL_Rect dst{x, y, 0, 0};
  SDL_QueryTexture(texture, nullptr, nullptr, &dst.w, &dst.h);
  SDL_RenderCopy(renderer, texture, nullptr, &dst);
  SDL_DestroyTexture(texture);
}

void TextRenderer::drawWrapped(int x, int y, int maxWidth, const std::string& text,
                                SDL_Color color) const {
  if (font == nullptr || text.empty()) {
    return;
  }
  SDL_Surface* surface = TTF_RenderUTF8_Blended_Wrapped(font, text.c_str(), color, maxWidth);
  if (surface == nullptr) {
    return;
  }
  SDL_Texture* texture = SDL_CreateTextureFromSurface(renderer, surface);
  SDL_FreeSurface(surface);
  if (texture == nullptr) {
    return;
  }
  SDL_Rect dst{x, y, 0, 0};
  SDL_QueryTexture(texture, nullptr, nullptr, &dst.w, &dst.h);
  SDL_RenderCopy(renderer, texture, nullptr, &dst);
  SDL_DestroyTexture(texture);
}
