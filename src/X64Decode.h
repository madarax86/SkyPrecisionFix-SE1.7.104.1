// Copyright (c) 2026 Ryan Zabcik
// SPDX-License-Identifier: MIT

#pragma once

#include <cstddef>
#include <cstdint>

namespace X64Decode
{
	struct DecodedInst
	{
		std::uint8_t   length{ 0 };        // 0 if decode failed / truncated
		bool           hasRipDisp32{ false };
		std::uint8_t   dispOffset{ 0 };    // byte offset of int32 disp32 within instruction
		std::uintptr_t ripTarget{ 0 };     // effective memory address when hasRipDisp32 == true

		bool           isRelCall{ false }; // E8 <rel32>
		bool           isRelJmp{ false };  // E9 <rel32> or EB <rel8>
		bool           isRet{ false };     // C3 / C2
		std::uintptr_t branchTarget{ 0 };  // target of isRelCall / E9 rel32
	};

	// Decodes one x86-64 instruction at a_code (up to a_maxBytes, max 15).
	[[nodiscard]] DecodedInst DecodeOne(
		const std::uint8_t* a_code,
		std::size_t         a_maxBytes,
		std::uintptr_t      a_runtimeAddr) noexcept;
}
