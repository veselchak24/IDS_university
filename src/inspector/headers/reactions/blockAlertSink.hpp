#pragma once

#include "reactions/alertSink.hpp"

// При алерте с blockRemoteIp пытается заблокировать входящий трафик с этого IPv4 (Windows Firewall)
class BlockAlertSink final : public IAlertSink {
 public:
  void emit(const Alert& alert) override;
};
