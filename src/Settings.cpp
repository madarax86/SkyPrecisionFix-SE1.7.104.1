// Copyright (c) 2026 Ryan Zabcik
// SPDX-License-Identifier: MIT

#include "Settings.h"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <string>

namespace
{
	std::string_view Trim(std::string_view a_sv) noexcept
	{
		while (!a_sv.empty() && std::isspace(static_cast<unsigned char>(a_sv.front()))) {
			a_sv.remove_prefix(1);
		}
		while (!a_sv.empty() && std::isspace(static_cast<unsigned char>(a_sv.back()))) {
			a_sv.remove_suffix(1);
		}
		return a_sv;
	}

	std::string ToLowerAscii(std::string_view a_sv)
	{
		std::string out(a_sv);
		std::transform(out.begin(), out.end(), out.begin(), [](unsigned char c) {
			return static_cast<char>(std::tolower(c));
		});
		return out;
	}

	bool ParseBool(std::string_view a_val, bool a_default) noexcept
	{
		const auto lower = ToLowerAscii(Trim(a_val));
		if (lower == "true" || lower == "1" || lower == "yes" || lower == "on") {
			return true;
		}
		if (lower == "false" || lower == "0" || lower == "no" || lower == "off") {
			return false;
		}
		return a_default;
	}

	double ParseDouble(std::string_view a_val, double a_default) noexcept
	{
		const auto trimmed = Trim(a_val);
		if (trimmed.empty()) {
			return a_default;
		}
		double result = a_default;
		const auto [ptr, ec] = std::from_chars(trimmed.data(), trimmed.data() + trimmed.size(), result);
		if (ec == std::errc{}) {
			return result;
		}
		return a_default;
	}

	template <class Callback>
	void ForEachIniEntry(std::string_view a_text, Callback&& a_cb)
	{
		std::string currentSection;
		std::size_t pos = 0;
		while (pos < a_text.size()) {
			const auto end = a_text.find('\n', pos);
			auto       line = (end == std::string_view::npos) ? a_text.substr(pos) : a_text.substr(pos, end - pos);
			pos = (end == std::string_view::npos) ? a_text.size() : (end + 1);

			// Strip inline comments
			if (const auto semi = line.find(';'); semi != std::string_view::npos) {
				line = line.substr(0, semi);
			}
			if (const auto hash = line.find('#'); hash != std::string_view::npos) {
				line = line.substr(0, hash);
			}

			line = Trim(line);
			if (line.empty()) {
				continue;
			}

			if (line.front() == '[' && line.back() == ']') {
				currentSection = ToLowerAscii(Trim(line.substr(1, line.size() - 2)));
				continue;
			}

			const auto eq = line.find('=');
			if (eq == std::string_view::npos) {
				continue;
			}

			const auto key = ToLowerAscii(Trim(line.substr(0, eq)));
			const auto val = Trim(line.substr(eq + 1));
			a_cb(currentSection, key, val);
		}
	}

	bool ReadFileToString(const std::filesystem::path& a_path, std::string& a_out)
	{
		std::ifstream in(a_path, std::ios::in | std::ios::binary);
		if (!in.is_open()) {
			return false;
		}
		std::ostringstream ss;
		ss << in.rdbuf();
		a_out = ss.str();
		// Strip UTF-8 BOM if present
		if (a_out.size() >= 3 &&
			static_cast<unsigned char>(a_out[0]) == 0xEF &&
			static_cast<unsigned char>(a_out[1]) == 0xBB &&
			static_cast<unsigned char>(a_out[2]) == 0xBF) {
			a_out.erase(0, 3);
		}
		return true;
	}
}

void PluginSettings::ParsePluginIniText(std::string_view a_text, PluginSettings& a_out)
{
	ForEachIniEntry(a_text, [&](const std::string& section, const std::string& key, std::string_view val) {
		if (section == "general" || section.empty()) {
			if (key == "bfixstars") {
				a_out.fixStars = ParseBool(val, a_out.fixStars);
			} else if (key == "bfixmoons") {
				a_out.fixMoons = ParseBool(val, a_out.fixMoons);
			} else if (key == "bverboselogging") {
				a_out.verboseLogging = ParseBool(val, a_out.verboseLogging);
			}
		}
	});
}

void PluginSettings::ParsePo3MoonIniText(std::string_view a_text, PluginSettings& a_out)
{
	ForEachIniEntry(a_text, [&](const std::string& section, const std::string& key, std::string_view val) {
		MoonOrbitConfig* target = nullptr;
		if (section == "masser") {
			target = &a_out.masser;
		} else if (section == "secunda") {
			target = &a_out.secunda;
		}
		if (!target) {
			return;
		}

		// Support both v2.0.2 ("Speed", "Days Offset") and v2.1.0+ ("fSpeed", "fDaysOffset")
		if (key == "speed" || key == "fspeed") {
			target->speed = ParseDouble(val, target->speed);
			a_out.hasPo3MoonIni = true;
		} else if (key == "days offset" || key == "fdaysoffset") {
			target->daysOffset = ParseDouble(val, target->daysOffset);
			a_out.hasPo3MoonIni = true;
		}
	});
}

void PluginSettings::Load(
	const std::filesystem::path& a_pluginIniPath,
	const std::filesystem::path& a_po3IniPath)
{
	std::string text;
	if (ReadFileToString(a_pluginIniPath, text)) {
		ParsePluginIniText(text, *this);
	} else {
		// Write default INI if none exists yet and directory is writable
		std::error_code ec;
		if (std::filesystem::exists(a_pluginIniPath.parent_path(), ec)) {
			std::ofstream out(a_pluginIniPath, std::ios::out | std::ios::trunc);
			if (out.is_open()) {
				out << "[General]\n"
					<< "; Reconstruct high-precision 64-bit double elapsed game time for star dome rotation.\n"
					<< "bFixStars = true\n\n"
					<< "; Reconstruct high-precision 64-bit double elapsed game time for Masser & Secunda.\n"
					<< "bFixMoons = true\n\n"
					<< "; Log extra runtime diagnostics to Documents\\My Games\\Skyrim Special Edition\\SKSE\\SkyPrecisionFix.log\n"
					<< "bVerboseLogging = false\n";
			}
		}
	}

	std::string po3Text;
	if (ReadFileToString(a_po3IniPath, po3Text)) {
		ParsePo3MoonIniText(po3Text, *this);
	}
}

PluginSettings& GetSettings() noexcept
{
	static PluginSettings s_settings;
	return s_settings;
}
