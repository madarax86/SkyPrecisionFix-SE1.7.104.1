// Copyright (c) 2026 Ryan Zabcik
// SPDX-License-Identifier: MIT

#pragma once

#include <cstddef>
#include <cstdint>

class Trampoline
{
public:
	~Trampoline();

	bool CreateNearModule(std::uintptr_t a_anchorAddr, std::size_t a_capacity = 4096);

	[[nodiscard]] void* Allocate(std::size_t a_size, std::size_t a_align = 16) noexcept;

	template <class T>
	[[nodiscard]] T* Allocate() noexcept
	{
		return static_cast<T*>(Allocate(sizeof(T), alignof(T)));
	}

	// Checks whether target is reachable by a signed 32-bit RIP-relative offset from nextInstructionAddr
	[[nodiscard]] static bool IsWithinRel32(std::uintptr_t a_nextInstrAddr, std::uintptr_t a_targetAddr) noexcept;

	// Writes bytes safely to read-only / executable pages using VirtualProtect + FlushInstructionCache
	static bool SafeWrite(std::uintptr_t a_dst, const void* a_src, std::size_t a_size) noexcept;

	template <class T>
	static bool SafeWriteValue(std::uintptr_t a_dst, const T& a_val) noexcept
	{
		return SafeWrite(a_dst, &a_val, sizeof(T));
	}

	// Replaces a 5-byte E8 <rel32> call with a call to a 14-byte absolute jump stub in the trampoline.
	// Returns the original call target, or 0 on failure.
	std::uintptr_t WriteCall5(std::uintptr_t a_callSiteAddr, std::uintptr_t a_newTarget) noexcept;

private:
	std::uint8_t* m_base{ nullptr };
	std::size_t   m_capacity{ 0 };
	std::size_t   m_used{ 0 };
};

Trampoline& GetTrampoline() noexcept;
