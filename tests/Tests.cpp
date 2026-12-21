// Copyright (c) 2026 Ryan Zabcik
// SPDX-License-Identifier: MIT

#include "AddressLibrary.h"
#include "Hooks.h"
#include "Settings.h"
#include "SkyMath.h"
#include "SkyrimTypes.h"
#include "Trampoline.h"
#include "X64Decode.h"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>

#include <cmath>
#include <cstdio>
#include <array>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace
{
	int g_failures = 0;

	void Check(bool a_cond, const char* a_expr, int a_line)
	{
		if (!a_cond) {
			std::fprintf(stderr, "[FAIL] Line %d: %s\n", a_line, a_expr);
			++g_failures;
		}
	}

#define CHECK(expr) Check((expr), #expr, __LINE__)

	void TestSkyMathPrecisionAt521Days()
	{
		std::puts("Running TestSkyMathPrecisionAt521Days...");

		// Simulate 120 frames at 60 FPS (2.0 real seconds) at TimeScale = 20 on Day 521
		const float rawDays = 521.0f;
		float       gameHour = 21.5f;
		const float dtReal = 1.0f / 60.0f;
		const float timeScale = 20.0f;
		const float dHoursPerFrame = (dtReal * timeScale) / 3600.0f;

		int    vanillaStallFrames = 0;
		int    fixedStallFrames = 0;
		float  prevVanillaDays = rawDays + (gameHour / 24.0f);
		double prevExactDays = SkyMath::ComputeExactDaysPassed(prevVanillaDays, gameHour, rawDays);

		for (int frame = 0; frame < 120; ++frame) {
			gameHour += dHoursPerFrame;
			const float  vanillaDays = rawDays + (gameHour / 24.0f);
			const double exactDays = SkyMath::ComputeExactDaysPassed(vanillaDays, gameHour, rawDays);

			if (vanillaDays == prevVanillaDays) {
				++vanillaStallFrames;
			}
			if (exactDays <= prevExactDays) {
				++fixedStallFrames;
			}

			// Verify wrapped star phase matches exact astronomical phase modulo 1 revolution
			constexpr float kRotateDays = 1.002700f;
			const float     wrapped = SkyMath::ComputeWrappedStarDays(exactDays, kRotateDays, vanillaDays);
			CHECK(wrapped >= kRotateDays && wrapped < 2.0f * kRotateDays + 0.001f);

			const double exactPhase = std::fmod(exactDays / static_cast<double>(kRotateDays), 1.0);
			const double wrappedPhase = std::fmod(static_cast<double>(wrapped) / static_cast<double>(kRotateDays), 1.0);
			double       phaseDiff = std::abs(exactPhase - wrappedPhase);
			if (phaseDiff > 0.5) {
				phaseDiff = 1.0 - phaseDiff;
			}
			CHECK(phaseDiff < 1e-6);

			prevVanillaDays = vanillaDays;
			prevExactDays = exactDays;
		}

		// Vanilla 32-bit float at Day 521 MUST stall on >90% of 60-FPS frames (~112 of 120 frames),
		// whereas ComputeExactDaysPassed advances monotonically on EVERY single frame (0 stalls).
		std::printf("  Vanilla 32-bit stalled frames: %d / 120 | Fixed stalled frames: %d / 120\n",
			vanillaStallFrames, fixedStallFrames);
		CHECK(vanillaStallFrames > 100);
		CHECK(fixedStallFrames == 0);

		// Test midnight rollover continuity (521 23:59:59 -> 522 00:00:01)
		const float  hourBefore = 23.99972f;
		const float  daysBefore = 521.0f + (hourBefore / 24.0f);
		const double exactBefore = SkyMath::ComputeExactDaysPassed(daysBefore, hourBefore, 521.0f);

		const float  hourAfter = 0.00028f;
		const float  daysAfter = 522.0f + (hourAfter / 24.0f);
		const double exactAfter = SkyMath::ComputeExactDaysPassed(daysAfter, hourAfter, 522.0f);

		CHECK(exactAfter > exactBefore);
		CHECK(std::abs((exactAfter - exactBefore) - (0.00056 / 24.0)) < 1e-7);

		// Test console override fallback (GameDaysPassed set manually to 800.25 while rawDaysPassed remained 521)
		const double fallbackExact = SkyMath::ComputeExactDaysPassed(800.25f, 6.0f, 521.0f);
		CHECK(std::abs(fallbackExact - 800.25) < 1e-7);

		// Test 100,000 in-game days longevity
		const float  hugeRawDays = 100000.0f;
		const float  h1 = 22.0f;
		const float  h2 = 22.0f + dHoursPerFrame;
		const double d1 = SkyMath::ComputeExactDaysPassed(hugeRawDays + h1 / 24.0f, h1, hugeRawDays);
		const double d2 = SkyMath::ComputeExactDaysPassed(hugeRawDays + h2 / 24.0f, h2, hugeRawDays);
		CHECK(d2 > d1);
		CHECK(std::abs((d2 - d1) - ((static_cast<double>(h2) - static_cast<double>(h1)) / 24.0)) < 1e-10);
		CHECK(std::abs((d2 - d1) - (static_cast<double>(dHoursPerFrame) / 24.0)) < 1e-7);
	}

	void TestIniParsing()
	{
		std::puts("Running TestIniParsing...");

		// Test v2.0.2 po3_MoonMod.ini format
		PluginSettings s1;
		PluginSettings::ParsePo3MoonIniText(
			"[Masser]\nSpeed = 0.23958333333\nPhase Length in Days = 3\nDays Offset = 0.3125\n"
			"[Secunda]\nSpeed = 0.25\nDays Offset = 0.5\n",
			s1);
		CHECK(s1.hasPo3MoonIni);
		CHECK(std::abs(s1.masser.speed - 0.23958333333) < 1e-11);
		CHECK(std::abs(s1.masser.daysOffset - 0.3125) < 1e-9);
		CHECK(std::abs(s1.secunda.speed - 0.25) < 1e-9);
		CHECK(std::abs(s1.secunda.daysOffset - 0.5) < 1e-9);

		// Test v2.1.0+ po3_MoonMod.ini format
		PluginSettings s2;
		PluginSettings::ParsePo3MoonIniText(
			"[Masser]\nfSpeed = 0.21\nfDaysOffset = 0.125\n"
			"[Secunda]\nfSpeed = 0.2375\nfDaysOffset = 0.325\n",
			s2);
		CHECK(s2.hasPo3MoonIni);
		CHECK(std::abs(s2.masser.speed - 0.21) < 1e-9);
		CHECK(std::abs(s2.masser.daysOffset - 0.125) < 1e-9);
	}

	// Builds an in-memory Address Library "format 5" file (Skyrim 1.7.99+): 96-byte header + dense u32 RVA table
	std::vector<std::uint8_t> MakeFormat5File(
		std::uint32_t                    a_major,
		std::uint32_t                    a_minor,
		std::uint32_t                    a_build,
		std::uint32_t                    a_sub,
		const std::vector<std::uint32_t>& a_rvas,
		std::uint32_t                    a_pointerSize = 8,
		std::size_t                      a_trimBytes = 0)
	{
		std::vector<std::uint8_t> out;
		const auto put32 = [&out](std::uint32_t a_v) {
			for (int i = 0; i < 4; ++i) {
				out.push_back(static_cast<std::uint8_t>((a_v >> (8 * i)) & 0xFF));
			}
		};
		put32(5);
		put32(a_major);
		put32(a_minor);
		put32(a_build);
		put32(a_sub);
		const char exeName[] = "SkyrimSE.exe";
		for (std::size_t i = 0; i < 64; ++i) {
			out.push_back(i < sizeof(exeName) - 1 ? static_cast<std::uint8_t>(exeName[i]) : std::uint8_t{ 0 });
		}
		put32(a_pointerSize);
		put32(0);
		put32(static_cast<std::uint32_t>(a_rvas.size()));
		for (const auto rva : a_rvas) {
			put32(rva);
		}
		out.resize(out.size() - a_trimBytes);
		return out;
	}

	bool WriteBytes(const std::filesystem::path& a_path, const std::vector<std::uint8_t>& a_bytes)
	{
		std::ofstream f(a_path, std::ios::out | std::ios::binary | std::ios::trunc);
		f.write(reinterpret_cast<const char*>(a_bytes.data()), static_cast<std::streamsize>(a_bytes.size()));
		return static_cast<bool>(f);
	}

	void TestAddressLibraryFormat5Synthetic()
	{
		std::puts("Running TestAddressLibraryFormat5Synthetic...");

		std::vector<std::uint32_t> rvas(12, 0);
		rvas[1] = 0x1000;
		rvas[5] = 0x2000;
		rvas[9] = 0x3000;
		rvas[11] = 0x155260;

		const auto tmpDir = std::filesystem::temp_directory_path();
		const auto okPath = tmpDir / "spf_test_v5_ok.bin";
		const auto truncPath = tmpDir / "spf_test_v5_truncated.bin";
		const auto badPtrPath = tmpDir / "spf_test_v5_badptr.bin";

		CHECK(WriteBytes(okPath, MakeFormat5File(1, 7, 104, 0, rvas)));
		CHECK(WriteBytes(truncPath, MakeFormat5File(1, 7, 104, 0, rvas, 8, 4)));
		CHECK(WriteBytes(badPtrPath, MakeFormat5File(1, 7, 104, 0, rvas, 4)));

		{
			AddressLibrary                   lib;
			std::string                      err;
			const std::array<std::uint32_t, 4> expected{ 1, 7, 104, 0 };
			CHECK(lib.Load(okPath, &err, &expected));
			CHECK(lib.Format() == 5);
			CHECK(lib.Size() == 4);
			CHECK(lib.FindOffset(1).value_or(0) == 0x1000);
			CHECK(lib.FindOffset(11).value_or(0) == 0x155260);
			CHECK(!lib.FindOffset(0).has_value());   // ID 0 is never valid
			CHECK(!lib.FindOffset(2).has_value());   // RVA 0 == absent
			CHECK(!lib.FindOffset(12).has_value());  // beyond the table
			CHECK(lib.FindIdByOffset(0x3000).value_or(0) == 9);
			CHECK(lib.ResolveAddress(0x140000000ull, 5) == 0x140002000ull);
			CHECK(lib.ResolveAddress(0x140000000ull, 2) == 0);
		}

		{
			AddressLibrary                   lib;
			std::string                      err;
			const std::array<std::uint32_t, 4> wrongVersion{ 1, 7, 99, 0 };
			CHECK(!lib.Load(okPath, &err, &wrongVersion));  // header says 1.7.104.0
			CHECK(err.find("mismatch") != std::string::npos);
		}

		{
			AddressLibrary lib;
			std::string    err;
			CHECK(!lib.Load(truncPath, &err));
			CHECK(!lib.Load(badPtrPath, &err));
			CHECK(!lib.Load(tmpDir / "spf_test_does_not_exist.bin", &err));
		}

		std::error_code ec;
		std::filesystem::remove(okPath, ec);
		std::filesystem::remove(truncPath, ec);
		std::filesystem::remove(badPtrPath, ec);
	}

	void TestAddressLibrary1597()
	{
		const std::filesystem::path binPath = "version-1-5-97-0.bin";
		if (!std::filesystem::exists(binPath)) {
			std::puts("Skipping TestAddressLibrary1597 (version-1-5-97-0.bin not in working directory)");
			return;
		}

		std::puts("Running TestAddressLibrary1597...");
		AddressLibrary lib;
		std::string    err;
		CHECK(lib.Load(binPath, &err));
		CHECK(lib.Size() == 778674);

		CHECK(lib.FindOffset(243012).value_or(0) == 0x15AB4D8);  // VTABLE_Stars
		CHECK(lib.FindOffset(25788).value_or(0) == 0x3B9CB0);    // Stars::Update
		CHECK(lib.FindOffset(25789).value_or(0) == 0x3BA0F0);    // Next function after Stars::Update
		CHECK(lib.FindOffset(25626).value_or(0) == 0x3ADF90);    // Moon::Update
		CHECK(lib.FindOffset(502601).value_or(0) == 0x1DD8230);  // fStarsRotateDays float value
		CHECK(lib.FindOffset(514287).has_value());               // Calendar singleton
	}

	// Real Address Library of the user's 1.7.104.0 install (format 5). Skipped when the file is not next to the test exe.
	void TestAddressLibrary1704Real()
	{
		const std::filesystem::path binPath = "versionlib-1-7-104-0.bin";
		if (!std::filesystem::exists(binPath)) {
			std::puts("Skipping TestAddressLibrary1704Real (versionlib-1-7-104-0.bin not in working directory)");
			return;
		}

		std::puts("Running TestAddressLibrary1704Real...");
		AddressLibrary lib;
		std::string    err;
		const std::array<std::uint32_t, 4> expected{ 1, 7, 104, 0 };
		CHECK(lib.Load(binPath, &err, &expected));
		if (!err.empty()) {
			std::printf("  loader message: %s\n", err.c_str());
		}
		CHECK(lib.Format() == 5);
		CHECK(lib.Size() > 400000);  // non-zero entries only (addressCount is larger)

		// Every ID the plugin or po3_MoonMod 2.1.0 resolves on 1.7.104.0 must exist in the table.
		CHECK(lib.FindOffset(196521).has_value());  // VTABLE_Stars (AE)
		CHECK(lib.FindOffset(400447).has_value());  // Calendar singleton (AE) - also used by po3_MoonMod
		CHECK(lib.FindOffset(26169).has_value());   // Moon::Update (po3_MoonMod hook site, +0x146)
		CHECK(lib.FindOffset(26158).has_value());   // second po3_MoonMod patch target
		CHECK(lib.FindOffset(196437).has_value());  // VTABLE_Moon (AE)
		CHECK(!lib.FindOffset(0).has_value());      // ID 0 is never valid

		// Values read from the real file (stable for a given SkyrimSE.exe build).
		CHECK(lib.FindOffset(196521).value_or(0) == 0x186A0E0);
		CHECK(lib.FindOffset(400447).value_or(0) == 0x21A05D0);
		CHECK(lib.FindOffset(26169).value_or(0) == 0x40E0F0);
		CHECK(lib.FindIdByOffset(0x21A05D0).value_or(0) == 400447);
	}

	void TestCalendarRedirectLiveExecution()
	{
		std::puts("Running TestCalendarRedirectLiveExecution...");

		// Allocate a single executable page holding both mock global pointer, trampoline pointer, and mock Stars::Update
		auto* page = static_cast<std::uint8_t*>(
			::VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
		CHECK(page != nullptr);
		if (!page) return;

		auto* realCalGlobalSlot = reinterpret_cast<RE::Calendar**>(page + 0x100);
		auto* trampCalGlobalSlot = reinterpret_cast<RE::Calendar**>(page + 0x108);
		auto* codeBuf = page + 0x200;

		RE::TESGlobal realDaysGlobal{};
		realDaysGlobal.value = 521.5f;
		RE::Calendar realCal{};
		realCal.gameDaysPassed = &realDaysGlobal;

		RE::TESGlobal fakeDaysGlobal{};
		fakeDaysGlobal.value = 1.25f;
		RE::Calendar fakeCal{};
		fakeCal.gameDaysPassed = &fakeDaysGlobal;

		*realCalGlobalSlot = &realCal;
		*trampCalGlobalSlot = &fakeCal;

		// Emit x64 function:
		//   48 8B 05 <disp32 to realCalGlobalSlot>   mov rax, qword ptr [rip + disp32]
		//   48 8B 40 28                              mov rax, qword ptr [rax + 28h]
		//   F3 0F 10 40 34                           movss xmm0, dword ptr [rax + 34h]
		//   C3                                       ret
		const auto codeAddr = reinterpret_cast<std::uintptr_t>(codeBuf);
		const auto realSlotAddr = reinterpret_cast<std::uintptr_t>(realCalGlobalSlot);
		const auto trampSlotAddr = reinterpret_cast<std::uintptr_t>(trampCalGlobalSlot);

		codeBuf[0] = 0x48;
		codeBuf[1] = 0x8B;
		codeBuf[2] = 0x05;
		const auto origDisp = static_cast<std::int32_t>(
			static_cast<std::intptr_t>(realSlotAddr) - static_cast<std::intptr_t>(codeAddr + 7));
		std::memcpy(codeBuf + 3, &origDisp, 4);
		const std::uint8_t tail[] = {
			0x48, 0x8B, 0x40, 0x28,
			0xF3, 0x0F, 0x10, 0x40, 0x34,
			0xC3, 0xCC, 0xCC
		};
		std::memcpy(codeBuf + 7, tail, sizeof(tail));

		using SimFn = float (*)();
		auto fn = reinterpret_cast<SimFn>(codeBuf);
		CHECK(fn() == 521.5f);

		const std::size_t count = Hooks::RedirectCalendarReadsInFunction(
			codeAddr, 32, realSlotAddr, trampSlotAddr);
		CHECK(count == 1);
		CHECK(fn() == 1.25f);
		CHECK(realDaysGlobal.value == 521.5f);  // Untouched!

		::VirtualFree(page, 0, MEM_RELEASE);
	}

	// Executes the patched block at a_block in a Win64-ABI-faithful harness, exactly as set_moon_angle would:
	//   - the caller frame keeps the 32-byte home area [rsp, rsp+20h) free for callees (the patch relies on that)
	//   - rsp is 16-byte aligned at the first instruction of the block (as inside the real function body)
	//   - xmm7/xmm8 hold live values across the block (non-volatile: must survive) and xmm6 must receive the days
	// a_blockSize = bytes from the block start up to the instruction that follows the patched code ("join").
	struct BlockResult
	{
		double days;
		double xmm7After;
		double xmm8After;
	};

	BlockResult RunPatchedBlock(const std::uint8_t* a_block, std::size_t a_blockSize, RE::Calendar** a_calendarCell)
	{
		BlockResult result{ 0.0, 0.0, 0.0 };
		auto* execBuf = static_cast<std::uint8_t*>(
			::VirtualAlloc(nullptr, 1024, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
		CHECK(execBuf != nullptr);
		if (!execBuf) {
			return result;
		}

		static const std::uint8_t kProlog[] = {
			0x48, 0x83, 0xEC, 0x68,                    // sub rsp, 68h        (entry rsp = 8 mod 16 -> rsp 16-aligned)
			0x66, 0x0F, 0x7F, 0x74, 0x24, 0x30,        // movdqa [rsp+30h], xmm6
			0x66, 0x0F, 0x7F, 0x7C, 0x24, 0x40,        // movdqa [rsp+40h], xmm7
			0x66, 0x44, 0x0F, 0x7F, 0x44, 0x24, 0x50,  // movdqa [rsp+50h], xmm8
			0x48, 0x89, 0x54, 0x24, 0x20,              // mov    [rsp+20h], rdx   (Io*)
			0xF2, 0x0F, 0x10, 0x3A,                    // movsd  xmm7, [rdx]
			0xF2, 0x44, 0x0F, 0x10, 0x42, 0x08,        // movsd  xmm8, [rdx+8]
			0x48, 0x8B, 0xC1                           // mov    rax, rcx         (rax = Calendar**)
		};
		static const std::uint8_t kEpilog[] = {
			0x66, 0x0F, 0x28, 0xC6,                    // movapd xmm0, xmm6       (result)
			0x48, 0x8B, 0x54, 0x24, 0x20,              // mov    rdx, [rsp+20h]
			0xF2, 0x0F, 0x11, 0x7A, 0x10,              // movsd  [rdx+10h], xmm7
			0xF2, 0x44, 0x0F, 0x11, 0x42, 0x18,        // movsd  [rdx+18h], xmm8
			0x66, 0x0F, 0x6F, 0x74, 0x24, 0x30,        // movdqa xmm6, [rsp+30h]
			0x66, 0x0F, 0x6F, 0x7C, 0x24, 0x40,        // movdqa xmm7, [rsp+40h]
			0x66, 0x44, 0x0F, 0x6F, 0x44, 0x24, 0x50,  // movdqa xmm8, [rsp+50h]
			0x48, 0x83, 0xC4, 0x68,                    // add    rsp, 68h
			0xC3                                       // ret
		};

		std::size_t p = 0;
		std::memcpy(execBuf + p, kProlog, sizeof(kProlog));
		p += sizeof(kProlog);
		std::memcpy(execBuf + p, a_block, a_blockSize);  // keeps the relative layout (rel8 jumps stay valid)
		p += a_blockSize;
		std::memcpy(execBuf + p, kEpilog, sizeof(kEpilog));
		p += sizeof(kEpilog);
		::FlushInstructionCache(::GetCurrentProcess(), execBuf, p);

		struct Io
		{
			double in7;
			double in8;
			double out7;
			double out8;
		} io{ 1.25, -3.5, 0.0, 0.0 };

		using HarnessFn = double (*)(RE::Calendar**, Io*);
		auto harness = reinterpret_cast<HarnessFn>(execBuf);
		result.days = harness(a_calendarCell, &io);
		result.xmm7After = io.out7;
		result.xmm8After = io.out8;
		CHECK(io.out7 == io.in7);  // non-volatile xmm7 survived the call
		CHECK(io.out8 == io.in8);  // non-volatile xmm8 survived the call

		::VirtualFree(execBuf, 0, MEM_RELEASE);
		return result;
	}

	void CheckPatchedBlockComputesExactDays(const std::uint8_t* a_block, std::size_t a_blockSize)
	{
		RE::TESGlobal hourGlob{};
		hourGlob.value = 18.3456f;
		RE::TESGlobal daysGlob{};
		daysGlob.value = 521.0f + (hourGlob.value / 24.0f);  // Quantized 32-bit float!

		RE::Calendar cal{};
		cal.gameHour = &hourGlob;
		cal.gameDaysPassed = &daysGlob;
		cal.rawDaysPassed = 521.0f;

		RE::Calendar* calPtr = &cal;
		const BlockResult r = RunPatchedBlock(a_block, a_blockSize, &calPtr);
		const double expectedExactDays = 521.0 + static_cast<double>(hourGlob.value) / 24.0;

		std::printf("  Live patched x64 execution result: %.12f (expected %.12f, quantized float was %.12f)\n",
			r.days, expectedExactDays, static_cast<double>(daysGlob.value));

		CHECK(std::abs(r.days - expectedExactDays) < 1e-12);
		CHECK(std::abs(r.days - static_cast<double>(daysGlob.value)) > 1e-6);  // Proves higher precision than float!
	}

	// Block as emitted by po3_MoonMod 2.1.0 (1.7.104.0 build): set_moon_angle RVA 0x14B0, block at RVA 0x16A0..0x16D7.
	// Bytes copied from the real DLL (file offset 0xAA0). Always runs, no DLL needed.
	const std::uint8_t kPo3SplitBlock[0x38] = {
		0x48, 0x8B, 0x08, 0x48, 0x8B, 0x41, 0x28, 0x48, 0x85, 0xC0, 0x74, 0x1C, 0xF3, 0x0F, 0x10, 0x40,
		0x34, 0xEB, 0x1D, 0x49, 0xFF, 0xC7, 0x49, 0xFF, 0xCE, 0x49, 0x83, 0xFE, 0x06, 0x0F, 0x8D, 0x80,
		0xFE, 0xFF, 0xFF, 0xE9, 0xBC, 0xFE, 0xFF, 0xFF, 0xF3, 0x0F, 0x10, 0x05, 0x38, 0x86, 0x0C, 0x00,
		0x0F, 0x5A, 0xF0, 0xF2, 0x41, 0x0F, 0x58, 0xF0
	};

	void TestPo3SplitLayoutSyntheticPatch()
	{
		std::puts("Running TestPo3SplitLayoutSyntheticPatch...");
		constexpr std::size_t kPad = 0x40;
		std::vector<std::uint8_t> buf(kPad + sizeof(kPo3SplitBlock) + kPad, 0xCC);
		std::memcpy(buf.data() + kPad, kPo3SplitBlock, sizeof(kPo3SplitBlock));
		const std::vector<std::uint8_t> pristine = buf;

		// Unknown / mismatching code is never touched.
		std::vector<std::uint8_t> junk(4096, 0x90);
		const auto junkCopy = junk;
		CHECK(Hooks::PatchPo3MoonModBuffer(junk.data(), junk.size()) == 0);
		CHECK(junk == junkCopy);

		// A single changed byte of the signature (here: the movss fallback opcode) must refuse to patch.
		auto broken = pristine;
		broken[kPad + 0x28] = 0xF2;
		const auto brokenCopy = broken;
		CHECK(Hooks::PatchPo3MoonModBuffer(broken.data(), broken.size()) == 0);
		CHECK(broken == brokenCopy);

		// Two identical blocks -> ambiguous -> refuse (cannot tell which one is set_moon_angle).
		std::vector<std::uint8_t> twice(pristine);
		twice.insert(twice.end(), pristine.begin(), pristine.end());
		const auto twiceCopy = twice;
		CHECK(Hooks::PatchPo3MoonModBuffer(twice.data(), twice.size()) == 0);
		CHECK(twice == twiceCopy);

		Hooks::Po3PatchInfo info{};
		const std::uintptr_t patched = Hooks::PatchPo3MoonModBuffer(buf.data(), buf.size(), &Hooks::GetExactDaysPassedForHook, &info);
		CHECK(patched == reinterpret_cast<std::uintptr_t>(buf.data()) + kPad);
		if (!patched) {
			return;
		}
		CHECK(info.region1Size == 19);
		CHECK(info.region2Delta == 0x28);
		CHECK(info.region2Size == 11);
		CHECK(info.joinDelta == 0x33);

		// Only the two regions changed; the unrelated code between them and everything around is byte-identical.
		for (std::size_t i = 0; i < buf.size(); ++i) {
			const bool inR1 = i >= kPad + 3 && i < kPad + 19;  // first 3 bytes (mov rcx,[rax]) are unchanged anyway
			const bool inR2 = i >= kPad + 0x28 && i < kPad + 0x33;
			if (!inR1 && !inR2) {
				CHECK(buf[i] == pristine[i]);
			}
		}
		CHECK(buf[kPad + 18] == 0x15);  // jmp rel8: end of R1 (+19) -> R2 (+0x28)

		// Second pass finds nothing (idempotent), buffer unchanged.
		const auto afterFirst = buf;
		CHECK(Hooks::PatchPo3MoonModBuffer(buf.data(), buf.size()) == 0);
		CHECK(buf == afterFirst);

		CheckPatchedBlockComputesExactDays(buf.data() + kPad, info.joinDelta);
	}

	void TestPo3MoonModBinaryPatchAndLiveExecution()
	{
		const std::filesystem::path dllPath = "po3_MoonMod.dll";
		if (!std::filesystem::exists(dllPath)) {
			std::puts("Skipping TestPo3MoonModBinaryPatchAndLiveExecution (po3_MoonMod.dll not in working directory)");
			return;
		}

		std::puts("Running TestPo3MoonModBinaryPatchAndLiveExecution...");
		std::ifstream in(dllPath, std::ios::in | std::ios::binary | std::ios::ate);
		CHECK(in.is_open());
		const auto sz = static_cast<std::size_t>(in.tellg());
		in.seekg(0, std::ios::beg);
		std::vector<std::uint8_t> dllBytes(sz);
		CHECK(static_cast<bool>(in.read(reinterpret_cast<char*>(dllBytes.data()), static_cast<std::streamsize>(sz))));

		// Patch the real po3_MoonMod.dll bytes (in memory) and execute the patched block.
		Hooks::Po3PatchInfo info{};
		const std::uintptr_t patchedAddr =
			Hooks::PatchPo3MoonModBuffer(dllBytes.data(), dllBytes.size(), &Hooks::GetExactDaysPassedForHook, &info);
		CHECK(patchedAddr != 0);
		if (!patchedAddr) return;

		const std::size_t patchedOffset = patchedAddr - reinterpret_cast<std::uintptr_t>(dllBytes.data());
		std::printf("  Matched & patched po3_MoonMod.dll at file offset 0x%zX (%s layout)\n",
			patchedOffset, info.region2Size ? "split / 1.7.104.0" : "contiguous / 1.5.97");

		// File offsets of the known builds: 1.5.97 build = 0xA15 (RVA 0x1615), 1.7.104.0 build (2.1.0) = 0xAA0 (RVA 0x16A0).
		if (info.region2Size) {
			CHECK(patchedOffset == 0xAA0);
		} else {
			CHECK(patchedOffset == 0xA15);
		}

		CheckPatchedBlockComputesExactDays(dllBytes.data() + patchedOffset, info.region2Size ? info.joinDelta : info.region1Size);

		// Re-patching an already patched image must be a no-op.
		CHECK(Hooks::PatchPo3MoonModBuffer(dllBytes.data(), dllBytes.size()) == 0);
	}
}

int main()
{
	TestSkyMathPrecisionAt521Days();
	TestIniParsing();
	TestAddressLibraryFormat5Synthetic();
	TestAddressLibrary1597();
	TestAddressLibrary1704Real();
	TestCalendarRedirectLiveExecution();
	TestPo3SplitLayoutSyntheticPatch();
	TestPo3MoonModBinaryPatchAndLiveExecution();

	if (g_failures == 0) {
		std::puts("\nAll SkyPrecisionFix tests PASSED.");
		return 0;
	}
	std::fprintf(stderr, "\n%d test assertion(s) FAILED.\n", g_failures);
	return 1;
}
