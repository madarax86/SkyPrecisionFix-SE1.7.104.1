// Copyright (c) 2026 Ryan Zabcik
// SPDX-License-Identifier: MIT

#pragma once

#include <cstddef>
#include <cstdint>

// ---------------------------------------------------------------------------------------------------------------------
// Layout provenance (Skyrim 1.7.104.0 port)
//
// Every struct below is mirrored from CommonLibSSE-NG (SE/AE/1.7.x-aware forks), where none of TESGlobal, Calendar,
// NiAVObject, SkyObject, Stars or Moon carries a per-runtime layout variant: SE 1.5.97, AE 1.6.x and 1.7.x share them.
// That is documentation, NOT a check against SkyrimSE.exe 1.7.104.0. Hooks.cpp therefore validates the live Calendar
// object at runtime and falls back to vanilla behaviour if it does not look right.
//
// TODO(1.7.104.0) - manual confirmation (optional, the runtime guard already protects you): with bVerboseLogging=true the
// first Stars::Update frame logs GameDaysPassed / GameHour / rawDaysPassed read through these offsets; they must agree
// with the in-game time (hour in [0,24], rawDaysPassed ~= floor(GameDaysPassed)).
// ---------------------------------------------------------------------------------------------------------------------

namespace RE
{
	// Virtual function slots (CommonLibSSE-NG: SkyObject::Update // 03, NiAVObject::UpdateTransformAndBounds // 31)
	inline constexpr std::size_t kSkyObjectUpdateVtableSlot = 3;
	inline constexpr std::size_t kNiAVObjectUpdateTransformAndBoundsSlot = 0x31;

	struct BSString
	{
		const char*   data;      // 00
		std::uint16_t size;      // 08
		std::uint16_t capacity;  // 0A
		std::uint32_t pad0C;     // 0C
	};
	static_assert(sizeof(BSString) == 0x10);

	struct TESGlobal
	{
		void*         vtable;        // 00
		std::uint8_t  pad08[0x18];   // 08 - TESForm members
		BSString      formEditorID;  // 20
		std::uint8_t  type;          // 30
		std::uint8_t  pad31;         // 31
		std::uint16_t pad32;         // 32
		float         value;         // 34
	};
	static_assert(offsetof(TESGlobal, value) == 0x34);
	static_assert(sizeof(TESGlobal) == 0x38);

	struct Calendar
	{
		std::uint8_t  pad00;            // 00
		std::uint8_t  pad01;            // 01
		std::uint16_t pad02;            // 02
		std::uint32_t pad04;            // 04
		TESGlobal*    gameYear;         // 08
		TESGlobal*    gameMonth;        // 10
		TESGlobal*    gameDay;          // 18
		TESGlobal*    gameHour;         // 20
		TESGlobal*    gameDaysPassed;   // 28
		TESGlobal*    timeScale;        // 30
		std::uint32_t midnightsPassed;  // 38
		float         rawDaysPassed;    // 3C
	};
	static_assert(offsetof(Calendar, gameHour) == 0x20);
	static_assert(offsetof(Calendar, gameDaysPassed) == 0x28);
	static_assert(offsetof(Calendar, rawDaysPassed) == 0x3C);
	static_assert(sizeof(Calendar) == 0x40);

	struct NiPoint3
	{
		float x{ 0.0f };
		float y{ 0.0f };
		float z{ 0.0f };
	};
	static_assert(sizeof(NiPoint3) == 0xC);

	struct NiMatrix3
	{
		float entry[3][3]{
			{ 1.0f, 0.0f, 0.0f },
			{ 0.0f, 1.0f, 0.0f },
			{ 0.0f, 0.0f, 1.0f }
		};

		[[nodiscard]] bool operator==(const NiMatrix3& a_rhs) const noexcept
		{
			for (int r = 0; r < 3; ++r) {
				for (int c = 0; c < 3; ++c) {
					if (entry[r][c] != a_rhs.entry[r][c]) {
						return false;
					}
				}
			}
			return true;
		}

		[[nodiscard]] bool operator!=(const NiMatrix3& a_rhs) const noexcept
		{
			return !(*this == a_rhs);
		}
	};
	static_assert(sizeof(NiMatrix3) == 0x24);

	struct NiTransform
	{
		NiMatrix3 rotate;             // 00
		NiPoint3  translate;          // 24
		float     scale{ 1.0f };      // 30
	};
	static_assert(sizeof(NiTransform) == 0x34);

	struct NiUpdateData
	{
		float         time{ 0.0f };  // 00
		std::uint32_t flags{ 0 };    // 04
	};
	static_assert(sizeof(NiUpdateData) == 0x8);

	struct NiAVObject
	{
		void**        vtable;          // 000
		std::uint8_t  pad008[0x40];    // 008
		NiTransform   local;           // 048
		NiTransform   world;           // 07C
		NiTransform   previousWorld;   // 0B0
		std::uint8_t  worldBound[16];  // 0E4
		std::uint32_t flags;           // 0F4
		void*         userData;        // 0F8
		float         fadeAmount;      // 100
		std::uint32_t lastFrame;       // 104
		std::uint64_t pad108;          // 108

		// NiAVObject::UpdateTransformAndBounds is virtual slot 0x31 (same on SE 1.5.97 and AE/1.7.x per CommonLibSSE-NG)
		void UpdateTransformAndBounds(NiUpdateData& a_data)
		{
			using Fn = void (*)(NiAVObject*, NiUpdateData&);
			auto fn = reinterpret_cast<Fn>(vtable[kNiAVObjectUpdateTransformAndBoundsSlot]);
			fn(this, a_data);
		}
	};
	static_assert(offsetof(NiAVObject, local) == 0x48);
	static_assert(offsetof(NiAVObject, world) == 0x7C);
	static_assert(offsetof(NiAVObject, flags) == 0xF4);
	static_assert(sizeof(NiAVObject) == 0x110);

	using NiNode = NiAVObject;
	struct Sky;

	struct SkyObject
	{
		void**  vtable;  // 00
		NiNode* root;    // 08
	};
	static_assert(sizeof(SkyObject) == 0x10);

	struct Stars : SkyObject
	{
		NiNode*       stars;  // 10
		float         alpha;  // 18
		std::uint32_t pad1C;  // 1C
	};
	static_assert(offsetof(Stars, stars) == 0x10);
	static_assert(offsetof(Stars, alpha) == 0x18);
	static_assert(sizeof(Stars) == 0x20);

	struct Moon : SkyObject
	{
		NiNode*       moonNode;          // 10
		NiNode*       shadowNode;        // 18
		void*         moonMesh;          // 20
		void*         shadowMesh;        // 28
		BSString      stateTextures[8];  // 30
		float         angleFadeStart;    // B0
		float         angleFadeEnd;      // B4
		float         angleShadowEarly;  // B8
		float         speed;             // BC
		float         zOffset;           // C0
		std::uint32_t size;              // C4
		std::uint32_t updateMoonTex;     // C8
		float         unkCC;             // CC - current orbital angle (degrees)
		float         unkD0;             // D0
		std::uint32_t padD4;             // D4
	};
	static_assert(offsetof(Moon, stateTextures) == 0x30);
	static_assert(offsetof(Moon, unkCC) == 0xCC);
	static_assert(sizeof(Moon) == 0xD8);
}
