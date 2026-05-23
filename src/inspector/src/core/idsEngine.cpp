#include "core/idsEngine.hpp"

#include "parsers/packetDispatcher.hpp"

// Добавляет детектор в конец списка (порядок = порядок регистрации в ids_setup)
void IdsEngine::registerDetector(std::unique_ptr<IDetector> detector) {
  this->_detectors.push_back(std::move(detector));
}

void IdsEngine::process(const PacketFrame& frame) {
  const ParsedPacket packet = dispatchPacket(frame, this->_stats);
  if (std::holds_alternative<ParsedPacketNone>(packet)) {
    return;
  }
  for (auto& detector : this->_detectors) {
    detector->onPacket(packet, frame);
  }
}
