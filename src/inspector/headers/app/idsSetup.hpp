#pragma once

#include "app/cliOptions.hpp"
#include "config/baselineConfig.hpp"
#include "core/idsEngine.hpp"
#include "reactions/reactionManager.hpp"

#include <string>

/// Регистрация NIDS-детекторов (шторм подключений, port scan, RST, ARP)
void registerNidsDetectors(IdsEngine& engine, const CliOptions& opts, const BaselineConfig& baseline,
                             ReactionManager& reactions);
/// Регистрация HIPS-детекторов (ARP-таблица ОС, DHCP)
void registerHipsDetectors(IdsEngine& engine, const BaselineConfig& baseline,
                             ReactionManager& reactions);
/// Загрузка baseline.json. Возвращает предупреждения (нефатальные). При ошибке парсинга — IdsException
std::string loadBaselineFromOptions(const CliOptions& opts, BaselineConfig& baseline);
/// Подключение YAML rule engine. При ошибке — IdsException
void registerRulesEngine(IdsEngine& engine, const CliOptions& opts, ReactionManager& reactions);
/// Опциональные детекторы (например трассировка --trace)
void registerOptionalDetectors(IdsEngine& engine, const CliOptions& opts);
