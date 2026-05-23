#pragma once

#include <stdexcept>
#include <string>

/// Ошибка конфигурации, захвата, парсинга и прочих сбоев IDS
class IdsException : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};
