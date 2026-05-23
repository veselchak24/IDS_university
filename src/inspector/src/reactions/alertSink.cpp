#include "reactions/alertSink.hpp"

#include "reactions/blockAlertSink.hpp"

#include <fstream>
#include <iostream>

void ConsoleAlertSink::emit(const Alert& alert) {
  std::cout << "[" << alert.severity << "][" << alert.ruleId << "] " << alert.message
            << " iface=" << alert.capture_iface << " ts_us=" << alert.ts_us << "\n";
}

FileAlertSink::FileAlertSink(std::string path) : _path(std::move(path)) {}

void FileAlertSink::emit(const Alert& alert) {
  std::ofstream out(this->_path, std::ios::app);
  if (!out) {
    return;
  }
  out << "[" << alert.severity << "][" << alert.ruleId << "] " << alert.message
      << " iface=" << alert.capture_iface << " ts_us=" << alert.ts_us << "\n";
}


std::vector<std::unique_ptr<IAlertSink>> buildAlertSinks(const std::string& log_path, bool block_traffic) {
  std::vector<std::unique_ptr<IAlertSink>> sinks;
  sinks.push_back(std::make_unique<ConsoleAlertSink>());
  if (!log_path.empty()) {
    sinks.push_back(std::make_unique<FileAlertSink>(log_path));
  }
  if (block_traffic) {
    sinks.push_back(std::make_unique<BlockAlertSink>());
  }
  return sinks;
}
