// Copyright (c) 2026 Ryan Zabcik
// SPDX-License-Identifier: MIT

#pragma once

#include "AddressLibrary.h"
#include "SkyrimTypes.h"

#include <cstddef>
#include <cstdint>

namespace Hooks
{
	using ExactDaysFn = double (*)(const RE::Calendar*);

	// Exported for both runtime moon hook and unit-test machine-code verification
	double GetExactDaysPassedForHook(const RE::Calendar* a_calendar) noexcept;

	// Describes which bytes PatchPo3MoonModBuffer rewrote (all offsets relative to its return value).
	struct Po3PatchInfo
	{
		std::size_t region1Size{ 0 };   // bytes rewritten at the returned address
		std::size_t region2Delta{ 0 };  // distance from the returned address to a 2nd rewritten region (0 = none)
		std::size_t region2Size{ 0 };   // size of that 2nd region
		std::size_t joinDelta{ 0 };     // split layout only: where the original code continues (addsd xmm6, xmm8)
	};

	// Scans a buffer (e.g. po3_MoonMod.dll .text) for po3_MoonMod's single-precision
	// Calendar::gameDaysPassed read in set_moon_angle (float -> cvtps2pd xmm6, xmm0) and patches it in-place
	// so xmm6 receives the 64-bit exact elapsed days returned by a_fn(Calendar*). Two layouts are known:
	//   - contiguous 30-byte block (po3_MoonMod built for 1.5.97): one 30-byte rewrite
	//   - split block (po3_MoonMod 2.1.0 built for 1.7.104.0): a 19-byte rewrite plus an 11-byte rewrite
	// The signature must match exactly once (split layout) or the first match is used (legacy layout).
	// Returns the patched address or 0 (nothing modified). a_info (optional) receives the layout.
	std::uintptr_t PatchPo3MoonModBuffer(
		std::uint8_t* a_buf,
		std::size_t   a_size,
		ExactDaysFn   a_fn = &GetExactDaysPassedForHook,
		Po3PatchInfo* a_info = nullptr) noexcept;

	// Redirects RIP-relative loads of a_realCalendarPtrAddr inside [a_funcAddr, a_funcAddr + a_funcSize)
	// to read from a_trampCalendarPtrAddr instead. Returns number of patched instructions.
	std::size_t RedirectCalendarReadsInFunction(
		std::uintptr_t a_funcAddr,
		std::size_t    a_funcSize,
		std::uintptr_t a_realCalendarPtrAddr,
		std::uintptr_t a_trampCalendarPtrAddr) noexcept;

	bool Install(const AddressLibrary& a_addrLib);
	void OnDataLoaded() noexcept;
}
