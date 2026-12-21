// Copyright (c) 2026 Ryan Zabcik
// SPDX-License-Identifier: MIT

#include "Logger.h"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>
#include <KnownFolders.h>
#include <ShlObj.h>

#include <chrono>
#include <fstream>

namespace Log
{
	namespace
	{
		std::mutex    g_mutex;
		std::ofstream g_file;
	}

	void Init(std::wstring_view a_pluginName)
	{
		std::scoped_lock lock(g_mutex);
		if (g_file.is_open()) {
			return;
		}

		PWSTR docsPath = nullptr;
		std::filesystem::path logPath;
		if (SUCCEEDED(::SHGetKnownFolderPath(FOLDERID_Documents, KF_FLAG_DEFAULT, nullptr, &docsPath)) && docsPath) {
			logPath = docsPath;
			::CoTaskMemFree(docsPath);
			logPath /= L"My Games";
			logPath /= L"Skyrim Special Edition";
			logPath /= L"SKSE";
		} else {
			logPath = L"Data\\SKSE\\Plugins";
		}

		std::error_code ec;
		std::filesystem::create_directories(logPath, ec);
		logPath /= std::wstring(a_pluginName) + L".log";

		g_file.open(logPath, std::ios::out | std::ios::trunc);
	}

	void WriteLine(std::string_view a_level, std::string_view a_msg)
	{
		SYSTEMTIME st{};
		::GetLocalTime(&st);

		const auto formatted = std::format(
			"[{:04d}-{:02d}-{:02d} {:02d}:{:02d}:{:02d}.{:03d}] [{}] {}\n",
			st.wYear, st.wMonth, st.wDay,
			st.wHour, st.wMinute, st.wSecond, st.wMilliseconds,
			a_level, a_msg);

		std::scoped_lock lock(g_mutex);
		if (g_file.is_open()) {
			g_file << formatted;
			g_file.flush();
		}
	}
}
