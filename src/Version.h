// Copyright (c) 2026 Ryan Zabcik
// SPDX-License-Identifier: MIT

#pragma once

#include <cstdint>
#include <string_view>

namespace Version
{
	inline constexpr std::uint32_t MAJOR = 1;
	inline constexpr std::uint32_t MINOR = 0;
	inline constexpr std::uint32_t PATCH = 0;
	inline constexpr std::uint32_t PACKED = (MAJOR << 24) | (MINOR << 16) | (PATCH << 4);

	inline constexpr std::string_view PROJECT = "SkyPrecisionFix";
	inline constexpr std::string_view VERSION_STR = "1.0.0";
}
