#include "detection/packetTraceLog.hpp"

PacketTraceLog& PacketTraceLog::instance() {
  static PacketTraceLog log;
  return log;
}

void PacketTraceLog::push(std::string line) {
  std::lock_guard lock(this->_mutex);
  if (this->_lines.size() >= kMaxLines) {
    this->_lines.pop_front();
  }
  this->_lines.push_back(std::move(line));
}

std::vector<std::string> PacketTraceLog::drain() {
  std::lock_guard lock(this->_mutex);
  std::vector<std::string> out;
  out.reserve(this->_lines.size());
  while (!this->_lines.empty()) {
    out.push_back(std::move(this->_lines.front()));
    this->_lines.pop_front();
  }
  return out;
}
