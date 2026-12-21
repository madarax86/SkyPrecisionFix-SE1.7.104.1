// Copyright (c) 2026 Ryan Zabcik
// SPDX-License-Identifier: MIT

#include "AddressLibrary.h"
#include "Hooks.h"
#include "Logger.h"
#include "Settings.h"
#include "Version.h"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>

#include <cstddef>
#include <cstdint>
#include <exception>
#include <string_view>

namespace SKSE
{
	using PluginHandle = std::uint32_t;

	struct SKSEInterface
	{
		std::uint32_t skseVersion;
		std::uint32_t runtimeVersion;
		std::uint32_t editorVersion;
		std::uint32_t isEditor;
		void* (*QueryInterface)(std::uint32_t a_id);
		PluginHandle (*GetPluginHandle)();
		std::uint32_t (*GetReleaseIndex)();
		const void* (*GetPluginInfo)(const char* a_name);
	};

	struct MessagingInterface
	{
		enum : std::uint32_t
		{
			kInterfaceID = 5,
			kVersion = 2
		};

		enum : std::uint32_t
		{
			kPostLoad = 0,
			kPostPostLoad = 1,
			kPreLoadGame = 2,
			kPostLoadGame = 3,
			kSaveGame = 4,
			kDeleteGame = 5,
			kInputLoaded = 6,
			kNewGame = 7,
			kDataLoaded = 8
		};

		struct Message
		{
			const char*   sender;
			std::uint32_t type;
			std::uint32_t dataLen;
			void*         data;
		};

		using EventCallback = void (*)(Message* a_msg);

		std::uint32_t interfaceVersion;
		bool (*RegisterListener)(PluginHandle a_listener, const char* a_sender, EventCallback a_callback);
		bool (*Dispatch)(PluginHandle a_sender, std::uint32_t a_messageType, void* a_data, std::uint32_t a_dataLen, const char* a_receiver);
		void* (*GetEventDispatcher)(std::uint32_t a_dispatcherId);
	};

	struct UnpackedVersion
	{
		std::uint16_t major;
		std::uint16_t minor;
		std::uint16_t build;
		std::uint16_t sub;
	};

	constexpr UnpackedVersion UnpackRuntimeVersion(std::uint32_t a_ver) noexcept
	{
		return {
			static_cast<std::uint16_t>((a_ver >> 24) & 0x0FF),
			static_cast<std::uint16_t>((a_ver >> 16) & 0x0FF),
			static_cast<std::uint16_t>((a_ver >> 4) & 0xFFF),
			static_cast<std::uint16_t>(a_ver & 0x00F)
		};
	}

	// SKSE packs runtime versions as (major << 24) | (minor << 16) | (build << 4) | sub
	constexpr std::uint32_t MakeRuntimeVersion(std::uint32_t a_major, std::uint32_t a_minor, std::uint32_t a_build, std::uint32_t a_sub = 0) noexcept
	{
		return ((a_major & 0xFF) << 24) | ((a_minor & 0xFF) << 16) | ((a_build & 0xFFF) << 4) | (a_sub & 0xF);
	}

	// Skyrim 1.7.104.0 = (1 << 24) | (7 << 16) | (104 << 4) | 0 = 0x01070680
	inline constexpr std::uint32_t RUNTIME_SSE_1_7_104 = MakeRuntimeVersion(1, 7, 104, 0);
	static_assert(RUNTIME_SSE_1_7_104 == 0x01070680);

	// Mirror of SKSE's SKSEPluginVersionData (PluginAPI.h). SKSE >= 2.2 reads this export instead of SKSEPlugin_Query.
	struct PluginVersionData
	{
		enum : std::uint32_t
		{
			kVersion = 1
		};

		// versionIndependence
		enum : std::uint32_t
		{
			kVersionIndependent_AddressLibraryPostAE = 1u << 0,  // plugin uses the Address Library (AE era)
			kVersionIndependent_Signatures = 1u << 1,
			kVersionIndependent_StructsPost629 = 1u << 2  // plugin uses struct layouts compatible with 1.6.629+
		};

		// versionIndependenceEx
		enum : std::uint32_t
		{
			kVersionIndependentEx_NoStructUse = 1u << 0,
			kVersionIndependentEx_AddressLibraryV5 = 1u << 1  // required by SKSE 2.3+ for Address Library format 5 (Skyrim 1.7.99+)
		};

		std::uint32_t dataVersion;             // 000
		std::uint32_t pluginVersion;           // 004
		char          name[256];               // 008
		char          author[256];             // 108
		char          supportEmail[252];       // 208
		std::uint32_t versionIndependenceEx;   // 304
		std::uint32_t versionIndependence;     // 308
		std::uint32_t compatibleVersions[16];  // 30C - left empty: compatibility is decided by the Address Library flags
		std::uint32_t seVersionRequired;       // 34C
	};
	static_assert(offsetof(PluginVersionData, name) == 0x008);
	static_assert(offsetof(PluginVersionData, author) == 0x108);
	static_assert(offsetof(PluginVersionData, supportEmail) == 0x208);
	static_assert(offsetof(PluginVersionData, versionIndependenceEx) == 0x304);
	static_assert(offsetof(PluginVersionData, versionIndependence) == 0x308);
	static_assert(offsetof(PluginVersionData, compatibleVersions) == 0x30C);
	static_assert(offsetof(PluginVersionData, seVersionRequired) == 0x34C);
	static_assert(sizeof(PluginVersionData) == 0x350);

	template <std::size_t N>
	constexpr void CopyCString(char (&a_dst)[N], std::string_view a_src) noexcept
	{
		for (std::size_t i = 0; i < a_src.size() && i + 1 < N; ++i) {
			a_dst[i] = a_src[i];
		}
	}

	constexpr PluginVersionData MakePluginVersionData() noexcept
	{
		PluginVersionData data{};
		data.dataVersion = PluginVersionData::kVersion;
		data.pluginVersion = Version::PACKED;
		CopyCString(data.name, Version::PROJECT);
		CopyCString(data.author, "Ryan Zabcik");
		data.versionIndependenceEx = PluginVersionData::kVersionIndependentEx_AddressLibraryV5;
		data.versionIndependence =
			PluginVersionData::kVersionIndependent_AddressLibraryPostAE |
			PluginVersionData::kVersionIndependent_StructsPost629;
		data.seVersionRequired = 0;
		return data;
	}
}

// Exported data symbol read by SKSE before it calls SKSEPlugin_Load. No 1.5.97 lock: the runtime gate lives in SKSEPlugin_Load.
extern "C" __declspec(dllexport) constinit SKSE::PluginVersionData SKSEPlugin_Version = SKSE::MakePluginVersionData();

namespace
{
	SKSE::UnpackedVersion g_runtimeVer{};

	void HandleMessage(SKSE::MessagingInterface::Message* a_msg)
	{
		// Install on kPostPostLoad so po3_MoonMod.dll (which installs on kPostLoad) has already applied its hooks
		if (a_msg->type == SKSE::MessagingInterface::kPostPostLoad) {
			GetSettings().Load();
			Log::Info(
				"Settings loaded: bFixStars={}, bFixMoons={}, bVerboseLogging={}, po3_MoonMod.ini detected={}",
				GetSettings().fixStars,
				GetSettings().fixMoons,
				GetSettings().verboseLogging,
				GetSettings().hasPo3MoonIni);

			AddressLibrary addrLib;
			std::string    err;
			if (!addrLib.LoadForRuntime(g_runtimeVer.major, g_runtimeVer.minor, g_runtimeVer.build, g_runtimeVer.sub, &err)) {
				Log::Error("Address Library load failed: {}", err);
				return;
			}
			Log::Info("Loaded Address Library format {} ({} entries)", addrLib.Format(), addrLib.Size());

			if (Hooks::Install(addrLib)) {
				Log::Info("SkyPrecisionFix hooks installed successfully.");
			} else {
				Log::Warn("SkyPrecisionFix completed hook installation with warnings (check messages above).");
			}
		} else if (a_msg->type == SKSE::MessagingInterface::kDataLoaded) {
			Hooks::OnDataLoaded();
		}
	}

	void OnSKSEMessage(SKSE::MessagingInterface::Message* a_msg)
	{
		if (!a_msg) {
			return;
		}

		// Never let a C++ exception unwind into SKSE / the game: a failed install must simply leave vanilla behaviour
		try {
			HandleMessage(a_msg);
		} catch (const std::exception& e) {
			Log::Error("Unhandled exception while processing SKSE message {}: {}", a_msg->type, e.what());
		} catch (...) {
			Log::Error("Unhandled unknown exception while processing SKSE message {}", a_msg->type);
		}
	}
}

extern "C" __declspec(dllexport) bool SKSEPlugin_Load(const SKSE::SKSEInterface* a_skse)
{
	Log::Init(L"SkyPrecisionFix");
	if (!a_skse) {
		return false;
	}

	if (a_skse->isEditor) {
		Log::Info("Loaded inside Creation Kit; marking incompatible.");
		return false;
	}

	g_runtimeVer = SKSE::UnpackRuntimeVersion(a_skse->runtimeVersion);
	Log::Info(
		"SkyPrecisionFix v{} loading on Skyrim runtime {}.{}.{}.{} (raw 0x{:08X}), SKSE version 0x{:08X}",
		Version::VERSION_STR,
		g_runtimeVer.major, g_runtimeVer.minor, g_runtimeVer.build, g_runtimeVer.sub,
		a_skse->runtimeVersion, a_skse->skseVersion);

	// Address Library IDs, vtable slots and struct layouts in this build were prepared for 1.7.104.0 only.
	// To try another 1.7.x runtime, add it here after re-checking the TODOs listed in Hooks.cpp.
	if (a_skse->runtimeVersion != SKSE::RUNTIME_SSE_1_7_104) {
		Log::Error(
			"Unsupported Skyrim runtime {}.{}.{}.{}; this build targets Skyrim 1.7.104.0. Plugin disabled.",
			g_runtimeVer.major, g_runtimeVer.minor, g_runtimeVer.build, g_runtimeVer.sub);
		return false;
	}

	const auto handle = a_skse->GetPluginHandle();

	auto* messaging = static_cast<SKSE::MessagingInterface*>(
		a_skse->QueryInterface(SKSE::MessagingInterface::kInterfaceID));
	if (!messaging || messaging->interfaceVersion < 1) {
		Log::Error("Failed to query SKSE MessagingInterface.");
		return false;
	}

	if (!messaging->RegisterListener(handle, "SKSE", &OnSKSEMessage)) {
		Log::Error("Failed to register SKSE message listener.");
		return false;
	}

	Log::Info("SkyPrecisionFix v{} loaded; waiting for kPostPostLoad.", Version::VERSION_STR);
	return true;
}
