#include "ui/alertFormat.hpp"

#include <sstream>

FormattedAlert formatAlert(const Alert& alert) {
  FormattedAlert out{};
  std::ostringstream ss;
  ss << "[" << ids_ui::severityLabel(alert.severity) << "] " << alert.ruleId << ": "
     << alert.message;
  out.text = ss.str();
  out.color = ids_ui::severityColor(alert.severity);
  return out;
}
