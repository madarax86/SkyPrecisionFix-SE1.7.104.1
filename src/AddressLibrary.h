// Copyright (c) 2026 Ryan Zabcik
// SPDX-License-Identifier: MIT

#pragma once

#include <array>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

// Reader for the "Address Library for SKSE Plugins" (meh321) .bin databases.
//
// Supported on-disk formats (first uint32 of the file):
//   1 : version-1-5-97-0.bin     Skyrim SE 1.5.x    delta-compressed (id, offset) pairs
//   2 : versionlib-1-6-*.bin     Skyrim AE 1.6.x    delta-compressed (id, offset) pairs
//   5 : versionlib-1-7-*.bin     Skyrim 1.7.99+     96-byte header + dense uint32 RVA table indexed directly by ID
//                                                   (RVA == 0 means "this ID has no address in this runtime")
//
// Skyrim 1.7.104.0 ships format 5 (NOT format 2).
class AddressLibrary
{
public:
	struct Entry
	{
		std::uint64_t id{ 0 };
		std::uint64_t offset{ 0 };
	};

	// If a_expectedVersion is given ({ major, minor, build, sub }), the version stored in the file header must match it.
	bool Load(
		const std::filesystem::path&        a_binPath,
		std::string*                        a_errorOut = nullptr,
		const std::array<std::uint32_t, 4>* a_expectedVersion = nullptr);

	// Looks for Data\SKSE\Plugins\versionlib-<ver>.bin (1.6+/1.7+) and then version-<ver>.bin (1.5.x)
	// and verifies that the header version equals the given runtime version.
	bool LoadForRuntime(std::uint16_t a_major, std::uint16_t a_minor, std::uint16_t a_build, std::uint16_t a_sub, std::string* a_errorOut = nullptr);

	[[nodiscard]] std::optional<std::uint64_t> FindOffset(std::uint64_t a_id) const noexcept;

	// Reverse lookup (linear scan). Diagnostics only: used to print the Address Library ID of an address found by code analysis.
	[[nodiscard]] std::optional<std::uint64_t> FindIdByOffset(std::uint64_t a_offset) const noexcept;

	[[nodiscard]] std::uintptr_t ResolveAddress(std::uintptr_t a_moduleBase, std::uint64_t a_id) const noexcept;
	[[nodiscard]] std::size_t    Size() const noexcept { return m_entries.size(); }
	[[nodiscard]] std::uint32_t  Format() const noexcept { return m_format; }

private:
	std::vector<Entry> m_entries;  // sorted by id
	std::uint32_t      m_format{ 0 };
};
