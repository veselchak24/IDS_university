#pragma once

#include "reactions/alert.hpp"
#include "ui/idsUiStrings.hpp"

#include <SDL.h>
#include <string>

struct FormattedAlert {
  std::string text;
  SDL_Color color{230, 235, 245, 255};
};

FormattedAlert formatAlert(const Alert& alert);
