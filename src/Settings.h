// Copyright (c) 2026 Ryan Zabcik
// SPDX-License-Identifier: MIT

#pragma once

#include <filesystem>
#include <string_view>

struct MoonOrbitConfig
{
	double speed{ 0.0 };
	double daysOffset{ 0.0 };
};

struct PluginSettings
{
	bool fixStars{ true };
	bool fixMoons{ true };
	bool verboseLogging{ false };

	// Parsed from Data\SKSE\Plugins\po3_MoonMod.ini if present (supports both v2.0.2 and v2.1.0+ key names)
	bool            hasPo3MoonIni{ false };
	MoonOrbitConfig masser{ 0.23958333333, 0.3125 };
	MoonOrbitConfig secunda{ 0.2375, 0.325 };

	void Load(
		const std::filesystem::path& a_pluginIniPath = L"Data\\SKSE\\Plugins\\SkyPrecisionFix.ini",
		const std::filesystem::path& a_po3IniPath = L"Data\\SKSE\\Plugins\\po3_MoonMod.ini");

	static void ParsePluginIniText(std::string_view a_text, PluginSettings& a_out);
	static void ParsePo3MoonIniText(std::string_view a_text, PluginSettings& a_out);
};

PluginSettings& GetSettings() noexcept;
