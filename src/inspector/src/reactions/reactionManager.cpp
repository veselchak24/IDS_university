#include "reactions/reactionManager.hpp"

void ReactionManager::addSink(std::unique_ptr<IAlertSink> sink) {
  this->_sinks.push_back(std::move(sink));
}

// Вызывает emit у каждого sink (консоль, файл, UI-очередь и т.д.)
void ReactionManager::emit(const Alert& alert) const {
  for (const auto& sink : _sinks) {
    sink->emit(alert);
  }
}
