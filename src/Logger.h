// Copyright (c) 2026 Ryan Zabcik
// SPDX-License-Identifier: MIT

#pragma once

#include <filesystem>
#include <format>
#include <mutex>
#include <string>
#include <string_view>

namespace Log
{
	void Init(std::wstring_view a_pluginName);
	void WriteLine(std::string_view a_level, std::string_view a_msg);

	template <class... Args>
	void Info(std::format_string<Args...> a_fmt, Args&&... a_args)
	{
		WriteLine("INFO", std::format(a_fmt, std::forward<Args>(a_args)...));
	}

	template <class... Args>
	void Warn(std::format_string<Args...> a_fmt, Args&&... a_args)
	{
		WriteLine("WARN", std::format(a_fmt, std::forward<Args>(a_args)...));
	}

	template <class... Args>
	void Error(std::format_string<Args...> a_fmt, Args&&... a_args)
	{
		WriteLine("ERROR", std::format(a_fmt, std::forward<Args>(a_args)...));
	}
}
