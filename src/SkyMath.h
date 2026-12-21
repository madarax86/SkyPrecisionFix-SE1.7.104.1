// Copyright (c) 2026 Ryan Zabcik
// SPDX-License-Identifier: MIT

#pragma once

#include <cmath>

namespace SkyMath
{
	// Reconstructs 64-bit double elapsed in-game days from RE::Calendar without mutating GameDaysPassed.
	// GameHour is maintained in [0, 24) at ULP <= 2^-19 hr (~0.0069 in-game sec), whereas GameDaysPassed
	// loses fractional mantissa bits as a 32-bit float (reaching 5.27 in-game sec / 0.264 real sec steps at 512+ days).
	[[nodiscard]] inline double ComputeExactDaysPassed(
		float a_gameDaysPassed,
		float a_gameHour,
		float a_rawDaysPassed) noexcept
	{
		if (!std::isfinite(a_gameDaysPassed)) {
			return 1.0;
		}
		const double coarseDays = static_cast<double>(a_gameDaysPassed);
		if (!std::isfinite(a_gameHour)) {
			return coarseDays;
		}

		const double hourFrac = static_cast<double>(a_gameHour) / 24.0;

		if (std::isfinite(a_rawDaysPassed)) {
			const double fromRaw = static_cast<double>(a_rawDaysPassed) + hourFrac;
			if (std::abs(fromRaw - coarseDays) < 0.05) {
				return fromRaw;
			}
		}

		// Fallback if a console command or script modified GameDaysPassed independently of rawDaysPassed.
		const double integerDays = std::round(coarseDays - hourFrac);
		return integerDays + hourFrac;
	}

	// Wraps exact double elapsed days modulo fStarsRotateDays into [|T|, 2*|T|) as a 32-bit float.
	// Preserves the exact sidereal phase (mod 1 revolution) while keeping float precision at Day-1 ULP (~0.01 in-game sec).
	[[nodiscard]] inline float ComputeWrappedStarDays(
		double a_exactDays,
		float  a_starsRotateDays,
		float  a_fallbackDays) noexcept
	{
		const double period = static_cast<double>(a_starsRotateDays);
		if (!std::isfinite(a_exactDays) || !std::isfinite(period) || std::abs(period) <= 1e-6) {
			return a_fallbackDays;
		}

		const double absPeriod = std::abs(period);
		double       rem = std::fmod(a_exactDays, absPeriod);
		if (rem < 0.0) {
			rem += absPeriod;
		}

		return static_cast<float>(rem + absPeriod);
	}

	// Computes moon orbital angle in [0, 360) degrees matching po3_MoonMod's formula in full 64-bit double precision.
	[[nodiscard]] inline float ComputeMoonOrbitAngleDegrees(
		double a_exactDays,
		double a_speed,
		double a_daysOffset) noexcept
	{
		const double daySpeed = a_speed * 4.0;
		const double daysOffset = a_exactDays + a_daysOffset;
		const double cycles = daysOffset * daySpeed;
		return static_cast<float>((cycles - std::floor(cycles)) * 360.0);
	}
}
