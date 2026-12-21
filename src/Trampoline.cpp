// Copyright (c) 2026 Ryan Zabcik
// SPDX-License-Identifier: MIT

#include "Trampoline.h"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>

#include <cstring>
#include <limits>

namespace
{
	constexpr std::uintptr_t RoundUp(std::uintptr_t a_val, std::uintptr_t a_align) noexcept
	{
		if (a_align == 0) {
			return a_val;
		}
		const auto rem = a_val % a_align;
		return rem == 0 ? a_val : (a_val + a_align - rem);
	}

	constexpr std::uintptr_t RoundDown(std::uintptr_t a_val, std::uintptr_t a_align) noexcept
	{
		if (a_align == 0) {
			return a_val;
		}
		return a_val - (a_val % a_align);
	}

#pragma pack(push, 1)
	struct AbsJump14
	{
		std::uint8_t  ff{ 0xFF };
		std::uint8_t  modrm{ 0x25 };  // jmp qword ptr [rip + 0]
		std::int32_t  disp{ 0 };
		std::uint64_t target{ 0 };
	};
	static_assert(sizeof(AbsJump14) == 14);
#pragma pack(pop)
}

Trampoline::~Trampoline()
{
	if (m_base) {
		::VirtualFree(m_base, 0, MEM_RELEASE);
		m_base = nullptr;
	}
}

bool Trampoline::IsWithinRel32(std::uintptr_t a_nextInstrAddr, std::uintptr_t a_targetAddr) noexcept
{
	const auto diff = static_cast<std::intptr_t>(a_targetAddr) - static_cast<std::intptr_t>(a_nextInstrAddr);
	return diff >= std::numeric_limits<std::int32_t>::min() &&
	       diff <= std::numeric_limits<std::int32_t>::max();
}

bool Trampoline::CreateNearModule(std::uintptr_t a_anchorAddr, std::size_t a_capacity)
{
	if (m_base) {
		return true;
	}

	SYSTEM_INFO si{};
	::GetSystemInfo(&si);
	const auto gran = static_cast<std::uintptr_t>(si.dwAllocationGranularity);

	// Keep well inside +-2GB (use +-1.75GB margin so every function inside SkyrimSE.exe reaches easily)
	constexpr std::uintptr_t maxRadius = (static_cast<std::uintptr_t>(7) << 28);  // 1.75 GiB
	const std::uintptr_t minUser = reinterpret_cast<std::uintptr_t>(si.lpMinimumApplicationAddress);
	const std::uintptr_t maxUser = reinterpret_cast<std::uintptr_t>(si.lpMaximumApplicationAddress);

	const std::uintptr_t minAddr = (a_anchorAddr > minUser + maxRadius)
	                                   ? RoundUp(a_anchorAddr - maxRadius, gran)
	                                   : RoundUp(minUser, gran);
	const std::uintptr_t maxAddr = (a_anchorAddr + maxRadius < maxUser)
	                                   ? RoundDown(a_anchorAddr + maxRadius, gran)
	                                   : RoundDown(maxUser, gran);

	// Search outward from anchor downward first, then upward, to stay as close to .text as possible
	for (int dir = 0; dir < 2; ++dir) {
		std::uintptr_t cursor = (dir == 0) ? minAddr : RoundUp(a_anchorAddr, gran);
		const std::uintptr_t limit = (dir == 0) ? RoundDown(a_anchorAddr, gran) : maxAddr;

		while (cursor < limit) {
			MEMORY_BASIC_INFORMATION mbi{};
			if (!::VirtualQuery(reinterpret_cast<const void*>(cursor), &mbi, sizeof(mbi))) {
				break;
			}

			const auto regionBase = reinterpret_cast<std::uintptr_t>(mbi.BaseAddress);
			const auto regionEnd = regionBase + mbi.RegionSize;
			cursor = regionEnd;

			if (mbi.State == MEM_FREE) {
				const auto candidate = RoundUp(regionBase, gran);
				if (candidate < regionEnd && (regionEnd - candidate) >= a_capacity &&
					IsWithinRel32(a_anchorAddr, candidate + a_capacity)) {
					void* mem = ::VirtualAlloc(
						reinterpret_cast<void*>(candidate),
						a_capacity,
						MEM_COMMIT | MEM_RESERVE,
						PAGE_EXECUTE_READWRITE);
					if (mem) {
						m_base = static_cast<std::uint8_t*>(mem);
						m_capacity = a_capacity;
						m_used = 0;
						std::memset(m_base, 0xCC, m_capacity);
						return true;
					}
				}
			}
		}
	}

	return false;
}

void* Trampoline::Allocate(std::size_t a_size, std::size_t a_align) noexcept
{
	if (!m_base || a_size == 0) {
		return nullptr;
	}
	const std::size_t alignedOffset = static_cast<std::size_t>(RoundUp(m_used, a_align));
	if (alignedOffset + a_size > m_capacity) {
		return nullptr;
	}
	void* ptr = m_base + alignedOffset;
	m_used = alignedOffset + a_size;
	return ptr;
}

bool Trampoline::SafeWrite(std::uintptr_t a_dst, const void* a_src, std::size_t a_size) noexcept
{
	if (a_dst == 0 || !a_src || a_size == 0) {
		return false;
	}

	DWORD oldProtect = 0;
	if (!::VirtualProtect(reinterpret_cast<void*>(a_dst), a_size, PAGE_EXECUTE_READWRITE, &oldProtect)) {
		return false;
	}

	std::memcpy(reinterpret_cast<void*>(a_dst), a_src, a_size);
	::FlushInstructionCache(::GetCurrentProcess(), reinterpret_cast<const void*>(a_dst), a_size);

	DWORD dummy = 0;
	::VirtualProtect(reinterpret_cast<void*>(a_dst), a_size, oldProtect, &dummy);
	return true;
}

std::uintptr_t Trampoline::WriteCall5(std::uintptr_t a_callSiteAddr, std::uintptr_t a_newTarget) noexcept
{
	const auto* code = reinterpret_cast<const std::uint8_t*>(a_callSiteAddr);
	if (code[0] != 0xE8) {
		return 0;
	}

	std::int32_t origDisp = 0;
	std::memcpy(&origDisp, code + 1, sizeof(origDisp));
	const std::uintptr_t origTarget = (a_callSiteAddr + 5) + static_cast<std::intptr_t>(origDisp);

	auto* stub = Allocate<AbsJump14>();
	if (!stub) {
		return 0;
	}
	*stub = AbsJump14{};
	stub->target = static_cast<std::uint64_t>(a_newTarget);

	const auto stubAddr = reinterpret_cast<std::uintptr_t>(stub);
	if (!IsWithinRel32(a_callSiteAddr + 5, stubAddr)) {
		return 0;
	}

	std::uint8_t patch[5]{};
	patch[0] = 0xE8;
	const auto newDisp = static_cast<std::int32_t>(
		static_cast<std::intptr_t>(stubAddr) - static_cast<std::intptr_t>(a_callSiteAddr + 5));
	std::memcpy(patch + 1, &newDisp, sizeof(newDisp));

	if (!SafeWrite(a_callSiteAddr, patch, sizeof(patch))) {
		return 0;
	}

	return origTarget;
}

Trampoline& GetTrampoline() noexcept
{
	static Trampoline s_trampoline;
	return s_trampoline;
}
