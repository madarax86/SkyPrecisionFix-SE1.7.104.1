// Copyright (c) 2026 Ryan Zabcik
// SPDX-License-Identifier: MIT

#include "Hooks.h"

#include "Logger.h"
#include "Settings.h"
#include "SkyMath.h"
#include "Trampoline.h"
#include "X64Decode.h"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>

#include <cctype>
#include <cmath>
#include <cstring>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace Hooks
{
	namespace
	{
		// ----------------------------------------------------------------------------------------------------
		// Skyrim 1.7.104.0 Address Library IDs
		//
		// 1.7.x uses the AE ID space (same IDs as 1.6.x). The 1.5.97 IDs of the original plugin (243012, 25788,
		// 25789, 25626, 514287, 502601) are SE-only and MUST NOT be used here.
		//
		// NOTHING below was checked against SkyrimSE.exe 1.7.104.0 itself (the exe was not available to the port
		// author). What WAS checked: every ID below exists in the real versionlib-1-7-104-0.bin, and 400447 and 26169
		// are the very IDs the po3_MoonMod.dll build for 1.7.104.0 resolves. Provenance:
		//   - taken from CommonLibSSE-NG (REL::VariantID / RELOCATION_ID pairs; the AE IDs carry over to 1.7.x), or
		//   - read from the po3_MoonMod.dll 2.1.0 binary (ID_Calendar_Singleton, ID_Moon_Update), or
		//   - left at 0 = "TODO(1.7.104.0)": the plugin then degrades gracefully, see each feature below.
		// Every resolved ID is written to SkyPrecisionFix.log (RVA + absolute address) so it can be confirmed.
		// An ID that is missing from versionlib-1-7-104-0.bin, or that resolves to nothing plausible, only
		// disables the affected feature; it never patches anything.
		// ----------------------------------------------------------------------------------------------------

		// VTABLE_Stars = REL::VariantID(243012 /*SE*/, 196521 /*AE*/, ...). The SE half is exactly the ID the original
		// 1.5.97 plugin used, which supports the SE<->AE pairing. Address of the first virtual slot.
		constexpr std::uint64_t ID_VTABLE_Stars = 196521;

		// Calendar::GetSingleton = RELOCATION_ID(514287 /*SE*/, 400447 /*AE*/): address of the Calendar* global.
		// Self-validating: the Stars fix is only applied if Stars::Update itself reads exactly this address.
		constexpr std::uint64_t ID_Calendar_Singleton = 400447;

		// TODO(1.7.104.0): Address Library ID of the float value of GMST fStarsRotateDays (1.5.97 was ID 502601, SE-only).
		// Not found in any public source. While 0, the vanilla default (kDefaultStarsRotateDays) is used.
		// How to fill it in: see the log block "Diagnostics: data read by Stars::Update" written at kDataLoaded.
		constexpr std::uint64_t ID_fStarsRotateDays_Val = 370220;

		// Moon::Update hook site of po3_MoonMod 2.1.0 (build for 1.7.104.0). Read from the real po3_MoonMod.dll, not guessed:
		// it resolves Address Library ID 26169 (mov edx, 6639h) and installs a write_branch<6> (FF 25 <disp32>) at
		// that function + 0x146 (lea rdx,[rbx+146h]; same offset is emitted as the stub's return address, +6).
		// Only used by the legacy "Xbyak stub" fallback; the inline-signature patch needs neither value.
		// 1.5.97 used ID 25626 + 0x121. The stub prologue of the 1.7.104.0 build was NOT confirmed (see the fallback).
		constexpr std::uint64_t ID_Moon_Update = 26169;
		constexpr std::uintptr_t kPo3MoonHookSiteOffset = 0x146;

		constexpr float kDefaultStarsRotateDays = 1.002700f;  // vanilla fStarsRotateDays

		using StarsUpdateFn = void (*)(RE::Stars*, RE::Sky*, float);

		RE::Calendar**  g_realCalendarSingleton{ nullptr };
		RE::Calendar**  g_trampStarsCalendarPtr{ nullptr };
		const float*    g_fStarsRotateDaysPtr{ nullptr };
		StarsUpdateFn   g_origStarsUpdate{ nullptr };

		RE::Calendar    g_fakeStarsCalendar{};
		RE::TESGlobal   g_fakeStarsDaysGlobal{};
		bool            g_starsCalendarRedirected{ false };
		bool            g_loggedFirstStarsFrame{ false };
		bool            g_starsUpdatesWorldInternally{ false };
		bool            g_loggedImplausibleCalendar{ false };

		// Calendar chain already proven readable (avoids VirtualQuery on every frame)
		const RE::Calendar*  g_validatedCalendar{ nullptr };
		const RE::TESGlobal* g_validatedDaysGlobal{ nullptr };
		const RE::TESGlobal* g_validatedHourGlobal{ nullptr };

		struct GlobalCandidate
		{
			std::uintptr_t               address{ 0 };
			std::uint64_t                rva{ 0 };
			std::optional<std::uint64_t> id;
		};
		std::vector<GlobalCandidate> g_starsGlobalCandidates;

		// ---- PE image helpers ---------------------------------------------------------------------------

		struct ExeImage
		{
			std::uintptr_t              base{ 0 };
			std::size_t                 size{ 0 };
			const IMAGE_SECTION_HEADER* sections{ nullptr };
			WORD                        sectionCount{ 0 };

			[[nodiscard]] bool Contains(std::uintptr_t a_addr, std::size_t a_len = 1) const noexcept
			{
				return a_addr >= base && a_len <= size && (a_addr - base) <= (size - a_len);
			}

			[[nodiscard]] bool IsExecutable(std::uintptr_t a_addr) const noexcept
			{
				if (!Contains(a_addr)) {
					return false;
				}
				const std::uint64_t rva = a_addr - base;
				for (WORD i = 0; i < sectionCount; ++i) {
					const auto& sec = sections[i];
					if ((sec.Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0 &&
						rva >= sec.VirtualAddress &&
						rva < static_cast<std::uint64_t>(sec.VirtualAddress) + sec.Misc.VirtualSize) {
						return true;
					}
				}
				return false;
			}
		};

		bool TryGetExeImage(ExeImage& a_out) noexcept
		{
			const auto exeBase = reinterpret_cast<std::uintptr_t>(::GetModuleHandleW(nullptr));
			if (!exeBase) {
				return false;
			}
			const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(exeBase);
			if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
				return false;
			}
			const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(exeBase + static_cast<std::uintptr_t>(dos->e_lfanew));
			if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
				return false;
			}
			a_out.base = exeBase;
			a_out.size = nt->OptionalHeader.SizeOfImage;
			a_out.sections = IMAGE_FIRST_SECTION(nt);
			a_out.sectionCount = nt->FileHeader.NumberOfSections;
			return a_out.size != 0 && a_out.sectionCount != 0;
		}

		// True only if [a_ptr, a_ptr + a_size) is entirely committed, readable memory
		bool IsReadableRange(const void* a_ptr, std::size_t a_size) noexcept
		{
			if (!a_ptr || a_size == 0) {
				return false;
			}
			auto       addr = reinterpret_cast<std::uintptr_t>(a_ptr);
			const auto end = addr + a_size;
			if (end < addr) {
				return false;
			}

			constexpr DWORD kReadable = PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY |
			                            PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
			while (addr < end) {
				MEMORY_BASIC_INFORMATION mbi{};
				if (::VirtualQuery(reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) == 0) {
					return false;
				}
				if (mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) != 0 ||
					(mbi.Protect & kReadable) == 0) {
					return false;
				}
				const auto regionEnd = reinterpret_cast<std::uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
				if (regionEnd <= addr) {
					return false;
				}
				addr = regionEnd;
			}
			return true;
		}

		// Exact [begin, end) of the function starting at a_addr, from the PE exception directory (.pdata).
		// Replaces the 1.5.97 trick "size = next function's Address Library ID - this ID".
		// Exact [begin, end) of the function starting at a_addr, from the PE exception directory (.pdata),
		// following contiguous UNW_FLAG_CHAININFO chunks (used by 1.7.104.0).
		bool GetFunctionSizeFromPData(std::uintptr_t a_addr, std::size_t& a_sizeOut) noexcept
		{
			DWORD64     imageBase = 0;
			const auto* entry = ::RtlLookupFunctionEntry(static_cast<DWORD64>(a_addr), &imageBase, nullptr);
			if (!entry) {
				return false;
			}
			const auto begin = static_cast<std::uintptr_t>(imageBase) + entry->BeginAddress;
			auto       end = static_cast<std::uintptr_t>(imageBase) + entry->EndAddress;
			if (begin != a_addr || end <= begin) {
				return false;  // not the start of a function chunk
			}

			constexpr std::uint8_t kUnwFlagChainInfo = 0x04;
			for (int i = 0; i < 64; ++i) {
				DWORD64     nextBase = 0;
				const auto* next = ::RtlLookupFunctionEntry(static_cast<DWORD64>(end), &nextBase, nullptr);
				if (!next || nextBase != imageBase) {
					break;
				}
				const auto nextBegin = static_cast<std::uintptr_t>(nextBase) + next->BeginAddress;
				const auto nextEnd = static_cast<std::uintptr_t>(nextBase) + next->EndAddress;
				if (nextBegin != end || nextEnd <= nextBegin) {
					break;
				}
				const auto* unwindInfo = reinterpret_cast<const std::uint8_t*>(
					static_cast<std::uintptr_t>(nextBase) + next->UnwindData);
				if (!IsReadableRange(unwindInfo, 1) || (((unwindInfo[0] >> 3) & kUnwFlagChainInfo) == 0)) {
					break;
				}
				end = nextEnd;
			}

			a_sizeOut = end - begin;
			return true;
		}

		std::uintptr_t ResolveLogged(
			const AddressLibrary& a_lib,
			const ExeImage&       a_img,
			std::uint64_t         a_id,
			std::string_view      a_name)
		{
			if (a_id == 0) {
				Log::Warn("AddressLibrary: '{}' has no ID configured for 1.7.104.0 (TODO in Hooks.cpp)", a_name);
				return 0;
			}
			const auto off = a_lib.FindOffset(a_id);
			if (!off) {
				Log::Warn("AddressLibrary: ID {} ('{}') is not present in the Address Library file", a_id, a_name);
				return 0;
			}
			const auto addr = a_img.base + static_cast<std::uintptr_t>(*off);
			if (!a_img.Contains(addr)) {
				Log::Error("AddressLibrary: ID {} ('{}') -> RVA 0x{:X} is outside SkyrimSE.exe", a_id, a_name, *off);
				return 0;
			}
			Log::Info("AddressLibrary: ID {} ('{}') -> RVA 0x{:X} (0x{:X})", a_id, a_name, *off, addr);
			return addr;
		}

		// Runtime guard for the Calendar layout (offsets in SkyrimTypes.h were not checked against the 1.7.104.0 exe):
		// the whole pointer chain must be readable and the values must look like a game clock. Otherwise the caller
		// just runs vanilla Stars::Update.
		bool IsCalendarPlausible(const RE::Calendar* a_cal) noexcept
		{
			if (!a_cal) {
				return false;
			}
			if (a_cal != g_validatedCalendar && !IsReadableRange(a_cal, sizeof(RE::Calendar))) {
				return false;
			}

			const RE::TESGlobal* days = a_cal->gameDaysPassed;
			const RE::TESGlobal* hour = a_cal->gameHour;
			if (!days || !hour) {
				return false;
			}

			if (a_cal != g_validatedCalendar || days != g_validatedDaysGlobal || hour != g_validatedHourGlobal) {
				if (!IsReadableRange(days, sizeof(RE::TESGlobal)) || !IsReadableRange(hour, sizeof(RE::TESGlobal))) {
					return false;
				}
				g_validatedCalendar = a_cal;
				g_validatedDaysGlobal = days;
				g_validatedHourGlobal = hour;
			}

			const float d = days->value;
			const float h = hour->value;
			return std::isfinite(d) && d >= 0.0f && std::isfinite(h) && h >= 0.0f && h <= 24.01f;
		}

		// Diagnostics for the TODO fStarsRotateDays ID: remember every data address Stars::Update reads RIP-relatively
		void CollectStarsUpdateGlobals(
			const ExeImage&       a_img,
			const AddressLibrary& a_lib,
			std::uintptr_t        a_funcAddr,
			std::size_t           a_funcSize,
			std::uintptr_t        a_calendarAddr)
		{
			constexpr std::size_t kMaxCandidates = 48;
			g_starsGlobalCandidates.clear();

			const auto* code = reinterpret_cast<const std::uint8_t*>(a_funcAddr);
			std::size_t off = 0;
			while (off < a_funcSize && g_starsGlobalCandidates.size() < kMaxCandidates) {
				const auto inst = X64Decode::DecodeOne(code + off, a_funcSize - off, a_funcAddr + off);
				if (inst.length == 0) {
					++off;
					continue;
				}
				if (inst.hasRipDisp32 && inst.ripTarget != a_calendarAddr &&
					a_img.Contains(inst.ripTarget, sizeof(float)) && !a_img.IsExecutable(inst.ripTarget)) {
					bool known = false;
					for (const auto& c : g_starsGlobalCandidates) {
						known = known || (c.address == inst.ripTarget);
					}
					if (!known) {
						const std::uint64_t rva = inst.ripTarget - a_img.base;
						g_starsGlobalCandidates.push_back({ inst.ripTarget, rva, a_lib.FindIdByOffset(rva) });
					}
				}
				off += inst.length;
			}
		}

		void LogStarsGlobalCandidates()
		{
			if (g_starsGlobalCandidates.empty()) {
				return;
			}
			Log::Info("Diagnostics: data read by Stars::Update (look for the float ~= 1.0027 = fStarsRotateDays; "
					  "its 'AddressLibraryID' is the value for ID_fStarsRotateDays_Val in Hooks.cpp):");
			for (const auto& c : g_starsGlobalCandidates) {
				float      value = 0.0f;
				const bool readable = IsReadableRange(reinterpret_cast<const void*>(c.address), sizeof(float));
				if (readable) {
					std::memcpy(&value, reinterpret_cast<const void*>(c.address), sizeof(value));
				}
				const std::string idText = c.id ? std::to_string(*c.id) : std::string("none");
				const bool        likely = readable && std::fabs(value - kDefaultStarsRotateDays) < 0.01f;
				Log::Info("  address=0x{:X} RVA=0x{:X} AddressLibraryID={} asFloat={:.6f}{}",
					c.address, c.rva, idText, value, likely ? "   <== likely fStarsRotateDays" : "");
			}
		}

		bool ContainsCaseInsensitive(const char* a_haystack, std::string_view a_needle) noexcept
		{
			if (!a_haystack || a_needle.empty()) {
				return false;
			}
			const std::string_view hay(a_haystack);
			if (hay.size() < a_needle.size()) {
				return false;
			}
			for (std::size_t i = 0; i + a_needle.size() <= hay.size(); ++i) {
				bool match = true;
				for (std::size_t j = 0; j < a_needle.size(); ++j) {
					if (std::tolower(static_cast<unsigned char>(hay[i + j])) !=
						std::tolower(static_cast<unsigned char>(a_needle[j]))) {
						match = false;
						break;
					}
				}
				if (match) {
					return true;
				}
			}
			return false;
		}

		// Fallback high-precision moon angle setter if po3_MoonMod.dll is recompiled with a different layout
		float SetMoonAngle_Fallback(RE::Moon* a_moon) noexcept
		{
			const auto& settings = GetSettings();
			const bool  isMasser = a_moon && ContainsCaseInsensitive(a_moon->stateTextures[0].data, "Masser");
			const auto& cfg = isMasser ? settings.masser : settings.secunda;

			const RE::Calendar* cal = g_realCalendarSingleton ? *g_realCalendarSingleton : nullptr;
			const double        exactDays = GetExactDaysPassedForHook(cal);
			const float         angle = SkyMath::ComputeMoonOrbitAngleDegrees(exactDays, cfg.speed, cfg.daysOffset);

			if (a_moon) {
				a_moon->unkCC = angle;
			}
			return angle;
		}

		void Stars_Update_Hook(RE::Stars* a_stars, RE::Sky* a_sky, float a_arg2)
		{
			RE::Calendar* realCal = g_realCalendarSingleton ? *g_realCalendarSingleton : nullptr;
			const bool    calendarOk = g_starsCalendarRedirected && a_stars && IsCalendarPlausible(realCal);
			if (g_starsCalendarRedirected && a_stars && realCal && !calendarOk && !g_loggedImplausibleCalendar) {
				g_loggedImplausibleCalendar = true;
				Log::Warn("StarsFix: Calendar object at 0x{:X} does not look like a Calendar (layout mismatch?); running vanilla Stars::Update",
					reinterpret_cast<std::uintptr_t>(realCal));
			}
			if (!calendarOk || !g_trampStarsCalendarPtr) {
				if (g_trampStarsCalendarPtr) {
					*g_trampStarsCalendarPtr = realCal;
				}
				g_origStarsUpdate(a_stars, a_sky, a_arg2);
				return;
			}

			const float  rawGameDays = realCal->gameDaysPassed->value;
			const float  rawGameHour = realCal->gameHour->value;
			const float  rawIntDays = realCal->rawDaysPassed;
			float        rotateDays = kDefaultStarsRotateDays;
			if (g_fStarsRotateDaysPtr) {
				const float live = *g_fStarsRotateDaysPtr;
				if (std::isfinite(live) && std::fabs(live) > 0.1f && std::fabs(live) < 100.0f) {
					rotateDays = live;
				}
			}

			const double exactDays = SkyMath::ComputeExactDaysPassed(rawGameDays, rawGameHour, rawIntDays);
			const float  wrappedDays = SkyMath::ComputeWrappedStarDays(exactDays, rotateDays, rawGameDays);

			// Build private Calendar + TESGlobal snapshot so realCal->gameDaysPassed->value is NEVER mutated
			g_fakeStarsDaysGlobal = *realCal->gameDaysPassed;
			g_fakeStarsDaysGlobal.value = wrappedDays;

			g_fakeStarsCalendar = *realCal;
			g_fakeStarsCalendar.gameDaysPassed = &g_fakeStarsDaysGlobal;

			// Pass 1: Execute vanilla Stars::Update with Day-1 high-precision wrapped sidereal time
			*g_trampStarsCalendarPtr = &g_fakeStarsCalendar;
			g_origStarsUpdate(a_stars, a_sky, a_arg2);
			*g_trampStarsCalendarPtr = realCal;

			if (!a_stars->stars) {
				return;
			}

			const RE::NiMatrix3 smoothStarsLocalRot = a_stars->stars->local.rotate;
			const RE::NiMatrix3 smoothStarsWorldRot = a_stars->stars->world.rotate;
			const bool          hasDistinctRoot = (a_stars->root != nullptr && a_stars->root != a_stars->stars);
			const RE::NiMatrix3 smoothRootLocalRot = hasDistinctRoot ? a_stars->root->local.rotate : RE::NiMatrix3{};

			// Pass 2: Execute vanilla Stars::Update with real Calendar to guarantee 100% vanilla alpha/fade/flags,
			// then restore the smooth sidereal rotation matrix from Pass 1.
			g_origStarsUpdate(a_stars, a_sky, a_arg2);

			if (a_stars->stars->world.rotate != smoothStarsWorldRot) {
				g_starsUpdatesWorldInternally = true;
			}

			a_stars->stars->local.rotate = smoothStarsLocalRot;
			if (hasDistinctRoot) {
				a_stars->root->local.rotate = smoothRootLocalRot;
			}

			if (g_starsUpdatesWorldInternally) {
				RE::NiUpdateData updateData{ 0.0f, 0 };
				if (hasDistinctRoot) {
					a_stars->root->UpdateTransformAndBounds(updateData);
				} else {
					a_stars->stars->UpdateTransformAndBounds(updateData);
				}
			}

			if (!g_loggedFirstStarsFrame && GetSettings().verboseLogging) {
				g_loggedFirstStarsFrame = true;
				Log::Info(
					"First Stars::Update frame: GameDaysPassed={:.6f}, GameHour={:.6f}, rawDaysPassed={:.1f} -> "
					"exactDays={:.9f}, fStarsRotateDays={:.6f}, wrappedDays={:.7f}, internalWorldUpdate={}",
					rawGameDays, rawGameHour, rawIntDays,
					exactDays, rotateDays, wrappedDays, g_starsUpdatesWorldInternally);
			}
		}

		// If Stars::Update calls a small helper via E8 <rel32> that reads g_calendar, clone that leaf helper
		// into the trampoline with g_calendar repointed to g_trampStarsCalendarPtr and patch only Stars::Update's callsite.
		bool RedirectHelperCallsInStarsUpdate(
			std::uintptr_t a_funcAddr,
			std::size_t    a_funcSize,
			std::uintptr_t a_realCalendarPtrAddr,
			std::uintptr_t a_trampCalendarPtrAddr)
		{
			auto&       tramp = GetTrampoline();
			const auto* code = reinterpret_cast<const std::uint8_t*>(a_funcAddr);
			std::size_t patchedCalls = 0;

			std::size_t off = 0;
			while (off < a_funcSize) {
				const auto inst = X64Decode::DecodeOne(code + off, a_funcSize - off, a_funcAddr + off);
				if (inst.length == 0) {
					break;
				}

				if (inst.isRelCall && inst.branchTarget != 0) {
					// Inspect up to 0x60 bytes of callee for a RIP-relative read of g_calendar
					const auto* callee = reinterpret_cast<const std::uint8_t*>(inst.branchTarget);
					constexpr std::size_t kMaxCalleeBytes = 0x60;
					std::size_t calleeLen = 0;
					bool        touchesCalendar = false;
					bool        canClone = true;

					while (calleeLen < kMaxCalleeBytes) {
						const auto sub = X64Decode::DecodeOne(
							callee + calleeLen, kMaxCalleeBytes - calleeLen, inst.branchTarget + calleeLen);
						if (sub.length == 0) {
							canClone = false;
							break;
						}
						if (sub.hasRipDisp32 && sub.ripTarget == a_realCalendarPtrAddr) {
							touchesCalendar = true;
						}
						// Reject cloning if callee contains short/near relative jumps or calls we don't relocate
						if (sub.isRelCall || sub.isRelJmp ||
							(callee[calleeLen] >= 0x70 && callee[calleeLen] <= 0x7F) ||
							(sub.length >= 2 && callee[calleeLen] == 0x0F &&
							 callee[calleeLen + 1] >= 0x80 && callee[calleeLen + 1] <= 0x8F)) {
							// Allow simple je/jne inside leaf getter as long as jump stays within [0, kMaxCalleeBytes)
							if (callee[calleeLen] >= 0x70 && callee[calleeLen] <= 0x7F) {
								const auto rel8 = static_cast<std::int8_t>(callee[calleeLen + 1]);
								const auto dest = static_cast<std::intptr_t>(calleeLen + 2) + rel8;
								if (dest < 0 || dest >= static_cast<std::intptr_t>(kMaxCalleeBytes)) {
									canClone = false;
									break;
								}
							} else {
								canClone = false;
								break;
							}
						}
						calleeLen += sub.length;
						if (sub.isRet) {
							break;
						}
					}

					if (touchesCalendar && canClone && calleeLen > 0) {
						auto* cloned = static_cast<std::uint8_t*>(tramp.Allocate(calleeLen, 16));
						if (cloned) {
							std::memcpy(cloned, callee, calleeLen);
							const auto cloneBase = reinterpret_cast<std::uintptr_t>(cloned);

							// Relocate all RIP-relative displacements in cloned leaf function
							std::size_t cOff = 0;
							bool        relocOk = true;
							while (cOff < calleeLen) {
								const auto origSub = X64Decode::DecodeOne(
									callee + cOff, calleeLen - cOff, inst.branchTarget + cOff);
								if (origSub.length == 0) {
									relocOk = false;
									break;
								}
								if (origSub.hasRipDisp32) {
									const std::uintptr_t desiredTarget =
										(origSub.ripTarget == a_realCalendarPtrAddr)
											? a_trampCalendarPtrAddr
											: origSub.ripTarget;
									const std::uintptr_t cloneNextRip = cloneBase + cOff + origSub.length;
									if (!Trampoline::IsWithinRel32(cloneNextRip, desiredTarget)) {
										relocOk = false;
										break;
									}
									const auto newDisp = static_cast<std::int32_t>(
										static_cast<std::intptr_t>(desiredTarget) -
										static_cast<std::intptr_t>(cloneNextRip));
									std::memcpy(cloned + cOff + origSub.dispOffset, &newDisp, sizeof(newDisp));
								}
								cOff += origSub.length;
							}

							if (relocOk) {
								const auto callSite = a_funcAddr + off;
								const auto newRel = static_cast<std::int32_t>(
									static_cast<std::intptr_t>(cloneBase) -
									static_cast<std::intptr_t>(callSite + 5));
								if (Trampoline::IsWithinRel32(callSite + 5, cloneBase) &&
									Trampoline::SafeWriteValue(callSite + 1, newRel)) {
									++patchedCalls;
									Log::Info(
										"Stars::Update: redirected Calendar helper call at +0x{:X} -> cloned stub 0x{:X}",
										off, cloneBase);
								}
							}
						}
					}
				}

				off += inst.length;
			}

			return patchedCalls > 0;
		}

		bool InstallStarsFix(const AddressLibrary& a_addrLib, const ExeImage& a_img)
		{
			const auto vtableStarsAddr = ResolveLogged(a_addrLib, a_img, ID_VTABLE_Stars, "VTABLE_Stars");
			const auto calendarSingAddr = ResolveLogged(a_addrLib, a_img, ID_Calendar_Singleton, "Calendar singleton");
			const auto rotateDaysValAddr = ResolveLogged(a_addrLib, a_img, ID_fStarsRotateDays_Val, "fStarsRotateDays value");

			if (!vtableStarsAddr || !calendarSingAddr) {
				Log::Error("StarsFix: VTABLE_Stars / Calendar singleton could not be resolved; Stars fix disabled (vanilla behaviour)");
				return false;
			}

			auto* vtable = reinterpret_cast<std::uintptr_t*>(vtableStarsAddr);
			if (!a_img.Contains(vtableStarsAddr, (RE::kSkyObjectUpdateVtableSlot + 1) * sizeof(std::uintptr_t)) ||
				!a_img.Contains(calendarSingAddr, sizeof(std::uintptr_t)) ||
				!IsReadableRange(vtable, (RE::kSkyObjectUpdateVtableSlot + 1) * sizeof(std::uintptr_t)) ||
				!IsReadableRange(reinterpret_cast<const void*>(calendarSingAddr), sizeof(std::uintptr_t))) {
				Log::Error("StarsFix: resolved addresses are not readable inside SkyrimSE.exe; Stars fix disabled");
				return false;
			}

			// A real Stars vtable starts with functions that live in SkyrimSE.exe's code. This also detects a slot that
			// another plugin already hooked (then Stars::Update is not reachable from here and we must not touch it).
			for (std::size_t i = 0; i <= RE::kSkyObjectUpdateVtableSlot; ++i) {
				if (!a_img.IsExecutable(vtable[i])) {
					Log::Warn(
						"StarsFix: VTABLE_Stars[{}] = 0x{:X} is not SkyrimSE.exe code (wrong ID, or slot already hooked by another plugin); Stars fix disabled",
						i, vtable[i]);
					return false;
				}
			}

			// Stars::Update is taken from the vtable itself, so no Address Library ID is needed for it
			const std::uintptr_t starsUpdateAddr = vtable[RE::kSkyObjectUpdateVtableSlot];
			std::size_t          starsUpdateSize = 0;
			if (!GetFunctionSizeFromPData(starsUpdateAddr, starsUpdateSize) || starsUpdateSize < 0x40 || starsUpdateSize > 0x2000) {
				Log::Warn(
					"StarsFix: cannot determine the exact bounds of Stars::Update (0x{:X}) from .pdata (size 0x{:X}); refusing to patch it",
					starsUpdateAddr, starsUpdateSize);
				return false;
			}
			Log::Info("StarsFix: Stars::Update = VTABLE_Stars[{}] = 0x{:X} (RVA 0x{:X}), size 0x{:X} from .pdata",
				RE::kSkyObjectUpdateVtableSlot, starsUpdateAddr, starsUpdateAddr - a_img.base, starsUpdateSize);

			g_realCalendarSingleton = reinterpret_cast<RE::Calendar**>(calendarSingAddr);
			if (rotateDaysValAddr && a_img.Contains(rotateDaysValAddr, sizeof(float)) &&
				IsReadableRange(reinterpret_cast<const void*>(rotateDaysValAddr), sizeof(float))) {
				g_fStarsRotateDaysPtr = reinterpret_cast<const float*>(rotateDaysValAddr);
			} else {
				g_fStarsRotateDaysPtr = nullptr;
				Log::Warn(
					"StarsFix: fStarsRotateDays address unknown on 1.7.104.0 (TODO); assuming the vanilla value {:.6f}. "
					"Correct unless a mod changes GMST fStarsRotateDays.",
					kDefaultStarsRotateDays);
			}

			CollectStarsUpdateGlobals(a_img, a_addrLib, starsUpdateAddr, starsUpdateSize, calendarSingAddr);

			auto& tramp = GetTrampoline();
			g_trampStarsCalendarPtr = tramp.Allocate<RE::Calendar*>();
			if (!g_trampStarsCalendarPtr) {
				Log::Error("StarsFix: failed to allocate near-module Calendar pointer in trampoline");
				return false;
			}
			*g_trampStarsCalendarPtr = *g_realCalendarSingleton;

			// Hook VTABLE_Stars[3] (Stars::Update) first so g_trampStarsCalendarPtr is always managed on entry
			g_origStarsUpdate = reinterpret_cast<StarsUpdateFn>(starsUpdateAddr);
			const auto hookAddr = reinterpret_cast<std::uintptr_t>(&Stars_Update_Hook);
			const auto slotAddr = reinterpret_cast<std::uintptr_t>(&vtable[RE::kSkyObjectUpdateVtableSlot]);
			if (!Trampoline::SafeWriteValue(slotAddr, hookAddr)) {
				Log::Error("StarsFix: failed to hook VTABLE_Stars[{}]", RE::kSkyObjectUpdateVtableSlot);
				return false;
			}

			// Redirect Stars::Update's own Calendar pointer read(s) to g_trampStarsCalendarPtr
			const auto trampCalPtrAddr = reinterpret_cast<std::uintptr_t>(g_trampStarsCalendarPtr);
			const std::size_t directCount = RedirectCalendarReadsInFunction(
				starsUpdateAddr, starsUpdateSize, calendarSingAddr, trampCalPtrAddr);

			if (directCount > 0) {
				g_starsCalendarRedirected = true;
				Log::Info(
					"StarsFix: hooked VTABLE_Stars[{}] (0x{:X}) and redirected {} direct Calendar read(s) in Stars::Update (0x{:X}, size 0x{:X})",
					RE::kSkyObjectUpdateVtableSlot, vtableStarsAddr, directCount, starsUpdateAddr, starsUpdateSize);
				return true;
			}

			if (RedirectHelperCallsInStarsUpdate(starsUpdateAddr, starsUpdateSize, calendarSingAddr, trampCalPtrAddr)) {
				g_starsCalendarRedirected = true;
				Log::Info("StarsFix: hooked VTABLE_Stars[{}] and redirected Calendar helper call(s) in Stars::Update",
					RE::kSkyObjectUpdateVtableSlot);
				return true;
			}

			// Stars::Update never reads the Calendar singleton we resolved: wrong ID or different code shape.
			// Undo the vtable hook so the game runs completely untouched.
			if (Trampoline::SafeWriteValue(slotAddr, starsUpdateAddr)) {
				Log::Warn(
					"StarsFix: Stars::Update (0x{:X}..+0x{:X}) contains no read of the Calendar singleton 0x{:X}; "
					"vtable hook removed, Stars fix disabled (vanilla behaviour)",
					starsUpdateAddr, starsUpdateSize, calendarSingAddr);
			} else {
				Log::Warn("StarsFix: no Calendar reference found in Stars::Update; hook left in pass-through mode");
			}
			return false;
		}

		bool TryPatchPo3XbyakStubFallback(const AddressLibrary& a_addrLib, const ExeImage& a_img)
		{
			// ID_Moon_Update / kPo3MoonHookSiteOffset come from po3_MoonMod.dll 2.1.0 itself (see their definition).
			const auto moonUpdateAddr = ResolveLogged(a_addrLib, a_img, ID_Moon_Update, "Moon::Update");
			if (!moonUpdateAddr) {
				return false;
			}

			// po3_MoonMod hooks Moon::Update + kPo3MoonHookSiteOffset via trampoline.write_jmp<6> (FF 25 <disp32>)
			const std::uintptr_t hookSite = moonUpdateAddr + kPo3MoonHookSiteOffset;
			const auto*          siteBytes = reinterpret_cast<const std::uint8_t*>(hookSite);
			if (!IsReadableRange(siteBytes, 6) || siteBytes[0] != 0xFF || siteBytes[1] != 0x25) {
				return false;
			}

			const auto jmpInst = X64Decode::DecodeOne(siteBytes, 6, hookSite);
			if (!jmpInst.hasRipDisp32 || !jmpInst.ripTarget) {
				return false;
			}

			if (!IsReadableRange(reinterpret_cast<const void*>(jmpInst.ripTarget), sizeof(std::uintptr_t))) {
				return false;
			}
			const std::uintptr_t stubAddr = *reinterpret_cast<const std::uintptr_t*>(jmpInst.ripTarget);
			if (!stubAddr || !IsReadableRange(reinterpret_cast<const void*>(stubAddr), 16)) {
				return false;
			}

			const auto* stub = reinterpret_cast<const std::uint8_t*>(stubAddr);
			// Verify po3_MoonMod Xbyak Patch prologue:
			// 48 8B CF        mov rcx, rdi
			// 48 83 EC 20     sub rsp, 0x20
			// FF 15 <disp32>  call qword ptr [rip + funcLabel]
			if (stub[0] != 0x48 || stub[1] != 0x8B || stub[2] != 0xCF ||
				stub[3] != 0x48 || stub[4] != 0x83 || stub[5] != 0xEC || stub[6] != 0x20 ||
				stub[7] != 0xFF || stub[8] != 0x15) {
				// The stub of the 1.7.104.0 build of po3_MoonMod was not confirmed (only its install site was read from the
				// DLL), so show what is there: this is the data needed to adapt the check if it ever matters.
				std::string bytes;
				for (std::size_t i = 0; i < 16; ++i) {
					static constexpr char kHex[] = "0123456789ABCDEF";
					bytes += kHex[stub[i] >> 4];
					bytes += kHex[stub[i] & 0xF];
					bytes += ' ';
				}
				Log::Warn("MoonsFix: po3_MoonMod Xbyak stub at 0x{:X} has an unexpected prologue: {}", stubAddr, bytes);
				return false;
			}

			const auto callInst = X64Decode::DecodeOne(stub + 7, 6, stubAddr + 7);
			if (!callInst.hasRipDisp32 || !callInst.ripTarget) {
				return false;
			}

			const auto newFn = reinterpret_cast<std::uintptr_t>(&SetMoonAngle_Fallback);
			if (!Trampoline::SafeWriteValue(callInst.ripTarget, newFn)) {
				return false;
			}

			Log::Info(
				"MoonsFix: redirected po3_MoonMod Xbyak stub funcLabel (0x{:X}) -> high-precision SetMoonAngle_Fallback "
				"(Masser speed={:.8f} offset={:.4f}, Secunda speed={:.8f} offset={:.4f})",
				callInst.ripTarget,
				GetSettings().masser.speed, GetSettings().masser.daysOffset,
				GetSettings().secunda.speed, GetSettings().secunda.daysOffset);
			return true;
		}

		bool InstallMoonsFix(const AddressLibrary& a_addrLib, const ExeImage& a_img)
		{
			HMODULE po3Mod = ::GetModuleHandleW(L"po3_MoonMod.dll");
			if (!po3Mod) {
				Log::Info("MoonsFix: po3_MoonMod.dll is not loaded; skipping po3_MoonMod precision patch");
				return true;
			}

			const auto modBase = reinterpret_cast<std::uintptr_t>(po3Mod);
			const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(modBase);
			if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
				Log::Warn("MoonsFix: po3_MoonMod.dll has an invalid DOS header; skipping");
				return false;
			}
			const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(modBase + static_cast<std::uintptr_t>(dos->e_lfanew));
			if (nt->Signature != IMAGE_NT_SIGNATURE) {
				Log::Warn("MoonsFix: po3_MoonMod.dll has an invalid NT header; skipping");
				return false;
			}

			const auto* sec = IMAGE_FIRST_SECTION(nt);
			for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
				if ((sec->Characteristics & IMAGE_SCN_CNT_CODE) != 0 ||
					std::memcmp(sec->Name, ".text", 5) == 0) {
					auto*       secPtr = reinterpret_cast<std::uint8_t*>(modBase + sec->VirtualAddress);
					const auto  secSize = static_cast<std::size_t>(sec->Misc.VirtualSize);
					if (!IsReadableRange(secPtr, secSize)) {
						continue;  // e.g. an uncommitted .textbss: scanning it would fault
					}
					const auto  patchedAt = PatchPo3MoonModBuffer(secPtr, secSize, &GetExactDaysPassedForHook);
					if (patchedAt != 0) {
						Log::Info(
							"MoonsFix: patched po3_MoonMod.dll set_moon_angle at 0x{:X} (RVA +0x{:X}) to use 64-bit double exact elapsed days",
							patchedAt, patchedAt - modBase);
						return true;
					}
				}
			}

			if (TryPatchPo3XbyakStubFallback(a_addrLib, a_img)) {
				return true;
			}

			// Safe fallback: po3_MoonMod keeps running unpatched (vanilla float precision), nothing was modified
			Log::Warn(
				"MoonsFix: po3_MoonMod.dll loaded at 0x{:X}, but its set_moon_angle code matches none of the known signatures "
				"(1.5.97 contiguous block / 2.1.0 split block) and the legacy Xbyak-stub route did not apply "
				"(different po3_MoonMod build?). Moons keep running unpatched.",
				modBase);
			return false;
		}
	}

	double GetExactDaysPassedForHook(const RE::Calendar* a_calendar) noexcept
	{
		if (!a_calendar || !a_calendar->gameDaysPassed) {
			return 1.0;
		}
		const float gameDays = a_calendar->gameDaysPassed->value;
		const float gameHour = a_calendar->gameHour ? a_calendar->gameHour->value : std::numeric_limits<float>::quiet_NaN();
		return SkyMath::ComputeExactDaysPassed(gameDays, gameHour, a_calendar->rawDaysPassed);
	}

	std::uintptr_t PatchPo3MoonModBuffer(
		std::uint8_t* a_buf,
		std::size_t   a_size,
		ExactDaysFn   a_fn,
		Po3PatchInfo* a_info) noexcept
	{
		if (a_info) {
			*a_info = Po3PatchInfo{};
		}
		if (!a_buf || a_size < 30 || !a_fn) {
			return 0;
		}
		const auto fnAddr = static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(a_fn));

		// ---------------------------------------------------------------------------------------------
		// Layout A (po3_MoonMod built for 1.5.97): one contiguous 30-byte block in set_moon_angle:
		//   +00: 48 8B 08                    mov     rcx, qword ptr [rax]      ; Calendar*
		//   +03: 48 8B 41 28                 mov     rax, qword ptr [rcx+28h]  ; gameDaysPassed
		//   +07: 48 85 C0                    test    rax, rax
		//   +0A: 74 07                       je      +7
		//   +0C: F3 0F 10 40 34              movss   xmm0, dword ptr [rax+34h] ; 32-bit float value
		//   +11: EB 08                       jmp     +8
		//   +13: F3 0F 10 05 ?? ?? ?? ??     movss   xmm0, dword ptr [rip+...] ; 1.0f fallback
		//   +1B: 0F 5A F0                    cvtps2pd xmm6, xmm0               ; float -> double
		// ---------------------------------------------------------------------------------------------
		constexpr std::uint8_t kPrefixA[23] = {
			0x48, 0x8B, 0x08,
			0x48, 0x8B, 0x41, 0x28,
			0x48, 0x85, 0xC0,
			0x74, 0x07,
			0xF3, 0x0F, 0x10, 0x40, 0x34,
			0xEB, 0x08,
			0xF3, 0x0F, 0x10, 0x05
		};
		constexpr std::uint8_t kSuffixA[3] = { 0x0F, 0x5A, 0xF0 };

		// ---------------------------------------------------------------------------------------------
		// Layout B (po3_MoonMod 2.1.0 built for 1.7.104.0): the compiler moved the 1.0f fallback load out of line.
		// Verified by disassembling the real po3_MoonMod.dll (set_moon_angle = RVA 0x14B0, block at RVA 0x16A0):
		//   R1 = +00: 48 8B 08                mov     rcx, qword ptr [rax]      ; Calendar*
		//        +03: 48 8B 41 28             mov     rax, qword ptr [rcx+28h]  ; gameDaysPassed
		//        +07: 48 85 C0                test    rax, rax
		//        +0A: 74 d1                   je      R2                        ; d1 = 1C
		//        +0C: F3 0F 10 40 34          movss   xmm0, dword ptr [rax+34h]
		//        +11: EB d2                   jmp     R2+8                      ; d2 = 1D
		//        (+13 .. R2-1: unrelated code reached from elsewhere, must NOT be touched)
		//   R2 = +28: F3 0F 10 05 ?? ?? ?? ?? movss   xmm0, dword ptr [rip+...] ; 1.0f fallback
		//        +30: 0F 5A F0                cvtps2pd xmm6, xmm0
		//   JOIN=+33: F2 41 0F 58 F0          addsd   xmm6, xmm8                ; original code continues here
		// Only the two internal branches above enter R1/R2 (checked over the whole .text of that DLL), and no volatile
		// register other than rax/rcx/xmm0 is live at the join (checked by register-liveness over the function tail).
		//
		// Replacement (Win64 ABI):
		//   R1: 48 8B 08                       mov  rcx, [rax]        ; arg0 = Calendar*
		//       48 B8 <imm64>                  mov  rax, a_fn
		//       FF D0                          call rax               ; double a_fn(const Calendar*) -> xmm0
		//       66 90                          nop
		//       EB rel8                        jmp  R2
		//   R2: 66 0F 28 F0                    movapd xmm6, xmm0      ; xmm6 = exact days (double)
		//       0F 1F 80 00 00 00 00           nop dword ptr [rax+0]  ; falls through into JOIN
		// Stack: rsp is constant through the whole function body and the function already issues calls from that very
		// rsp (so it is 16-byte aligned there), and its 0x60-byte frame reserves the 32-byte home area [rsp, rsp+20h)
		// (locals start at rsp+20h). A direct call therefore needs no sub/add rsp. xmm6-xmm15 are non-volatile and
		// a_fn is an ordinary function, so xmm7/xmm8 (live across the block) are preserved by the callee.
		// ---------------------------------------------------------------------------------------------
		constexpr std::uint8_t kPrefixB[10] = { 0x48, 0x8B, 0x08, 0x48, 0x8B, 0x41, 0x28, 0x48, 0x85, 0xC0 };
		constexpr std::uint8_t kMovssLoadRip[4] = { 0xF3, 0x0F, 0x10, 0x05 };
		constexpr std::uint8_t kMovssLoadRax34[5] = { 0xF3, 0x0F, 0x10, 0x40, 0x34 };
		constexpr std::uint8_t kCvtPs2Pd[3] = { 0x0F, 0x5A, 0xF0 };
		constexpr std::uint8_t kAddsdXmm6Xmm8[5] = { 0xF2, 0x41, 0x0F, 0x58, 0xF0 };
		constexpr std::size_t  kR1Size = 19;
		constexpr std::size_t  kR2Size = 11;  // movss (8) + cvtps2pd (3)
		constexpr std::size_t  kMaxR2Distance = 0x80;

		// Returns the R2 offset relative to a_i when layout B matches at a_i, else 0.
		const auto matchB = [&](std::size_t a_i) noexcept -> std::size_t {
			if (a_i + kR1Size > a_size || std::memcmp(a_buf + a_i, kPrefixB, sizeof(kPrefixB)) != 0) {
				return 0;
			}
			if (a_buf[a_i + 10] != 0x74 ||
				std::memcmp(a_buf + a_i + 12, kMovssLoadRax34, sizeof(kMovssLoadRax34)) != 0 ||
				a_buf[a_i + 17] != 0xEB) {
				return 0;
			}
			const std::size_t r2 = 12 + static_cast<std::size_t>(a_buf[a_i + 11]);  // je target, relative to a_i
			if (r2 < kR1Size || r2 > kMaxR2Distance) {
				return 0;
			}
			if (19 + static_cast<std::size_t>(a_buf[a_i + 18]) != r2 + 8) {  // jmp must land right after the movss
				return 0;
			}
			if (a_i + r2 + kR2Size + sizeof(kAddsdXmm6Xmm8) > a_size) {
				return 0;
			}
			const auto* r2p = a_buf + a_i + r2;
			if (std::memcmp(r2p, kMovssLoadRip, sizeof(kMovssLoadRip)) != 0 ||
				std::memcmp(r2p + 8, kCvtPs2Pd, sizeof(kCvtPs2Pd)) != 0 ||
				std::memcmp(r2p + 11, kAddsdXmm6Xmm8, sizeof(kAddsdXmm6Xmm8)) != 0) {
				return 0;
			}
			return r2;
		};

		// Layout A first: the legacy build has exactly one block, take the first match.
		for (std::size_t i = 0; i + 30 <= a_size; ++i) {
			if (std::memcmp(a_buf + i, kPrefixA, sizeof(kPrefixA)) == 0 &&
				std::memcmp(a_buf + i + 27, kSuffixA, sizeof(kSuffixA)) == 0) {
				// 30-byte Win64 ABI-compliant replacement:
				//   48 8B 08                       mov    rcx, qword ptr [rax]
				//   48 B8 <imm64>                  mov    rax, a_fn
				//   48 83 EC 20                    sub    rsp, 20h
				//   FF D0                          call   rax
				//   48 83 C4 20                    add    rsp, 20h
				//   66 0F 28 F0                    movapd xmm6, xmm0
				//   0F 1F 00                       nop    dword ptr [rax]
				std::uint8_t patch[30]{};
				patch[0] = 0x48;
				patch[1] = 0x8B;
				patch[2] = 0x08;
				patch[3] = 0x48;
				patch[4] = 0xB8;
				std::memcpy(patch + 5, &fnAddr, sizeof(fnAddr));
				patch[13] = 0x48;
				patch[14] = 0x83;
				patch[15] = 0xEC;
				patch[16] = 0x20;
				patch[17] = 0xFF;
				patch[18] = 0xD0;
				patch[19] = 0x48;
				patch[20] = 0x83;
				patch[21] = 0xC4;
				patch[22] = 0x20;
				patch[23] = 0x66;
				patch[24] = 0x0F;
				patch[25] = 0x28;
				patch[26] = 0xF0;
				patch[27] = 0x0F;
				patch[28] = 0x1F;
				patch[29] = 0x00;

				const auto targetAddr = reinterpret_cast<std::uintptr_t>(a_buf + i);
				if (Trampoline::SafeWrite(targetAddr, patch, sizeof(patch))) {
					if (a_info) {
						a_info->region1Size = sizeof(patch);
					}
					return targetAddr;
				}
				return 0;
			}
		}

		// Layout B: must be unique, otherwise we cannot tell which block is set_moon_angle -> do nothing.
		std::size_t matchPos = 0;
		std::size_t matchR2 = 0;
		std::size_t matches = 0;
		for (std::size_t i = 0; i + kR1Size <= a_size; ++i) {
			if (const auto r2 = matchB(i)) {
				if (++matches == 1) {
					matchPos = i;
					matchR2 = r2;
				}
			}
		}
		if (matches != 1) {
			return 0;
		}

		std::uint8_t orig1[kR1Size]{};
		std::memcpy(orig1, a_buf + matchPos, kR1Size);

		std::uint8_t r1[kR1Size]{};
		r1[0] = 0x48;
		r1[1] = 0x8B;
		r1[2] = 0x08;
		r1[3] = 0x48;
		r1[4] = 0xB8;
		std::memcpy(r1 + 5, &fnAddr, sizeof(fnAddr));
		r1[13] = 0xFF;
		r1[14] = 0xD0;
		r1[15] = 0x66;
		r1[16] = 0x90;
		r1[17] = 0xEB;
		r1[18] = static_cast<std::uint8_t>(matchR2 - kR1Size);  // jmp R2 (rel8 from the end of R1)

		const std::uint8_t r2[kR2Size] = { 0x66, 0x0F, 0x28, 0xF0, 0x0F, 0x1F, 0x80, 0x00, 0x00, 0x00, 0x00 };

		const auto addr1 = reinterpret_cast<std::uintptr_t>(a_buf + matchPos);
		const auto addr2 = addr1 + matchR2;
		// The two regions are only consistent together: never leave one of them patched alone.
		if (!Trampoline::SafeWrite(addr1, r1, sizeof(r1))) {
			return 0;
		}
		if (!Trampoline::SafeWrite(addr2, r2, sizeof(r2))) {
			Trampoline::SafeWrite(addr1, orig1, sizeof(orig1));  // roll back
			return 0;
		}

		if (a_info) {
			a_info->region1Size = kR1Size;
			a_info->region2Delta = matchR2;
			a_info->region2Size = kR2Size;
			a_info->joinDelta = matchR2 + kR2Size;
		}
		return addr1;
	}

	std::size_t RedirectCalendarReadsInFunction(
		std::uintptr_t a_funcAddr,
		std::size_t    a_funcSize,
		std::uintptr_t a_realCalendarPtrAddr,
		std::uintptr_t a_trampCalendarPtrAddr) noexcept
	{
		if (!a_funcAddr || a_funcSize == 0 || !a_realCalendarPtrAddr || !a_trampCalendarPtrAddr) {
			return 0;
		}

		const auto* code = reinterpret_cast<const std::uint8_t*>(a_funcAddr);
		std::size_t patched = 0;
		std::size_t off = 0;

		while (off < a_funcSize) {
			if (code[off] == 0xCC && (off + 1 < a_funcSize) && code[off + 1] == 0xCC) {
				break;  // Reached inter-function INT3 alignment padding
			}
			const auto inst = X64Decode::DecodeOne(code + off, a_funcSize - off, a_funcAddr + off);
			if (inst.length == 0) {
				// Advance 1 byte only if padding/data encountered so we don't spin
				++off;
				continue;
			}

			if (inst.hasRipDisp32 && inst.ripTarget == a_realCalendarPtrAddr) {
				const std::uintptr_t nextRip = a_funcAddr + off + inst.length;
				if (Trampoline::IsWithinRel32(nextRip, a_trampCalendarPtrAddr)) {
					const auto newDisp = static_cast<std::int32_t>(
						static_cast<std::intptr_t>(a_trampCalendarPtrAddr) -
						static_cast<std::intptr_t>(nextRip));
					if (Trampoline::SafeWriteValue(a_funcAddr + off + inst.dispOffset, newDisp)) {
						++patched;
					}
				}
			}

			off += inst.length;
		}

		return patched;
	}

	bool Install(const AddressLibrary& a_addrLib)
	{
		const auto& settings = GetSettings();

		ExeImage img{};
		if (!TryGetExeImage(img)) {
			Log::Error("Failed to read the PE headers of SkyrimSE.exe; nothing was patched");
			return false;
		}

		// Anchor in the middle of the exe image (the old fixed 1.5.97 RVA is meaningless on 1.7.104.0):
		// any instruction in the image is then within +-2 GiB of the trampoline.
		if (!GetTrampoline().CreateNearModule(img.base + img.size / 2, 4096)) {
			Log::Error("Failed to allocate near-module trampoline within +-2GB of SkyrimSE.exe (0x{:X})", img.base);
			return false;
		}

		bool ok = true;
		if (settings.fixStars) {
			ok = InstallStarsFix(a_addrLib, img) && ok;
		} else {
			Log::Info("bFixStars is disabled in SkyPrecisionFix.ini");
		}

		if (settings.fixMoons) {
			ok = InstallMoonsFix(a_addrLib, img) && ok;
		} else {
			Log::Info("bFixMoons is disabled in SkyPrecisionFix.ini");
		}

		return ok;
	}

	void OnDataLoaded() noexcept
	{
		if (g_trampStarsCalendarPtr && g_realCalendarSingleton) {
			*g_trampStarsCalendarPtr = *g_realCalendarSingleton;
		}
		try {
			if (g_fStarsRotateDaysPtr) {
				Log::Info("DataLoaded: active fStarsRotateDays = {:.6f}", *g_fStarsRotateDaysPtr);
			}
			// Values are final once the ESMs are loaded: print the candidates while the ID is still a TODO (or on request)
			if (g_starsCalendarRedirected && (!g_fStarsRotateDaysPtr || GetSettings().verboseLogging)) {
				LogStarsGlobalCandidates();
			}
		} catch (...) {
			// logging must never take the game down
		}
	}
}
