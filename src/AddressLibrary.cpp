// Copyright (c) 2026 Ryan Zabcik
// SPDX-License-Identifier: MIT

#include "AddressLibrary.h"

#include <algorithm>
#include <cstring>
#include <format>
#include <fstream>
#include <utility>

namespace
{
	constexpr std::uint32_t kFormatSE = 1;     // version-1-5-97-0.bin
	constexpr std::uint32_t kFormatAE = 2;     // versionlib-1-6-*.bin
	constexpr std::uint32_t kFormatDense = 5;  // versionlib-1-7-99-0.bin and later

	// Format 5 header: u32 format | u32 version[4] | char exeName[64] | u32 pointerSize | u32 dataFormat | u32 addressCount
	// = 4 + 16 + 64 + 12 = 96 bytes, followed by addressCount * u32 RVAs (index == ID).
	constexpr std::size_t kDenseNameSize = 64;
	constexpr std::size_t kDenseHeaderSize = 4 + 16 + kDenseNameSize + 12;

	class BufferReader
	{
	public:
		explicit BufferReader(const std::vector<std::uint8_t>& a_buf) noexcept :
			m_data(a_buf.data()),
			m_size(a_buf.size())
		{}

		template <class T>
		bool Read(T& a_out) noexcept
		{
			if (m_pos + sizeof(T) > m_size) {
				return false;
			}
			std::memcpy(&a_out, m_data + m_pos, sizeof(T));
			m_pos += sizeof(T);
			return true;
		}

		bool Skip(std::size_t a_bytes) noexcept
		{
			if (m_pos + a_bytes > m_size) {
				return false;
			}
			m_pos += a_bytes;
			return true;
		}

	private:
		const std::uint8_t* m_data{ nullptr };
		std::size_t         m_size{ 0 };
		std::size_t         m_pos{ 0 };
	};

	void SetError(std::string* a_out, std::string a_msg)
	{
		if (a_out) {
			*a_out = std::move(a_msg);
		}
	}

	// Format 5: dense table, one u32 RVA per ID (0 == absent).
	bool ParseDense(
		BufferReader&                      a_reader,
		std::size_t                        a_fileSize,
		std::vector<AddressLibrary::Entry>& a_out,
		std::string*                       a_errorOut)
	{
		std::uint32_t pointerSize = 0;
		std::uint32_t dataFormat = 0;
		std::uint32_t addressCount = 0;
		if (!a_reader.Skip(kDenseNameSize) ||
			!a_reader.Read(pointerSize) ||
			!a_reader.Read(dataFormat) ||
			!a_reader.Read(addressCount)) {
			SetError(a_errorOut, "Malformed Address Library v5 header");
			return false;
		}

		if (pointerSize != 8 || dataFormat != 0 || addressCount == 0) {
			SetError(a_errorOut, std::format(
				"Invalid Address Library v5 header (pointerSize={}, dataFormat={}, addressCount={})",
				pointerSize, dataFormat, addressCount));
			return false;
		}

		const std::uint64_t expectedSize = kDenseHeaderSize + static_cast<std::uint64_t>(addressCount) * sizeof(std::uint32_t);
		if (static_cast<std::uint64_t>(a_fileSize) < expectedSize) {
			SetError(a_errorOut, std::format(
				"Address Library v5 file is truncated ({} bytes, expected at least {})", a_fileSize, expectedSize));
			return false;
		}

		a_out.clear();
		a_out.reserve(addressCount);
		for (std::uint32_t id = 0; id < addressCount; ++id) {
			std::uint32_t rva = 0;
			if (!a_reader.Read(rva)) {
				SetError(a_errorOut, "Unexpected EOF in Address Library v5 table");
				return false;
			}
			if (rva != 0) {
				a_out.push_back({ id, rva });  // already sorted by id
			}
		}

		if (a_out.empty()) {
			SetError(a_errorOut, "Address Library v5 table contains no addresses");
			return false;
		}
		return true;
	}

	// Formats 1 and 2: delta-compressed (id, offset) pairs.
	bool ParseDelta(
		BufferReader&                      a_reader,
		std::size_t                        a_fileSize,
		std::vector<AddressLibrary::Entry>& a_out,
		std::string*                       a_errorOut)
	{
		const auto eof = [&]() {
			SetError(a_errorOut, "Unexpected EOF in Address Library table");
			return false;
		};

		std::uint32_t nameLen = 0;
		if (!a_reader.Read(nameLen) || nameLen > 256 || !a_reader.Skip(nameLen)) {
			SetError(a_errorOut, "Malformed Address Library header");
			return false;
		}

		std::int32_t pointerSize = 0;
		std::int32_t addressCount = 0;
		if (!a_reader.Read(pointerSize) || !a_reader.Read(addressCount) || pointerSize <= 0 || addressCount <= 0) {
			SetError(a_errorOut, "Invalid Address Library counts");
			return false;
		}
		// Every table entry occupies at least one byte, so a count larger than the file is corrupt
		if (static_cast<std::uint64_t>(addressCount) > static_cast<std::uint64_t>(a_fileSize)) {
			SetError(a_errorOut, "Address Library entry count exceeds file size");
			return false;
		}

		const auto ptrSz = static_cast<std::uint64_t>(pointerSize);
		a_out.clear();
		a_out.resize(static_cast<std::size_t>(addressCount));

		std::uint64_t prevId = 0;
		std::uint64_t prevOffset = 0;

		for (auto& entry : a_out) {
			std::uint8_t type = 0;
			if (!a_reader.Read(type)) {
				return eof();
			}

			const std::uint8_t lo = type & 0x0F;
			const std::uint8_t hi = type >> 4;
			std::uint64_t      id = 0;
			std::uint64_t      offset = 0;

			switch (lo) {
			case 0:
				if (!a_reader.Read(id)) return eof();
				break;
			case 1:
				id = prevId + 1;
				break;
			case 2: {
				std::uint8_t d = 0;
				if (!a_reader.Read(d)) return eof();
				id = prevId + d;
				break;
			}
			case 3: {
				std::uint8_t d = 0;
				if (!a_reader.Read(d)) return eof();
				id = prevId - d;
				break;
			}
			case 4: {
				std::uint16_t d = 0;
				if (!a_reader.Read(d)) return eof();
				id = prevId + d;
				break;
			}
			case 5: {
				std::uint16_t d = 0;
				if (!a_reader.Read(d)) return eof();
				id = prevId - d;
				break;
			}
			case 6: {
				std::uint16_t v = 0;
				if (!a_reader.Read(v)) return eof();
				id = v;
				break;
			}
			case 7: {
				std::uint32_t v = 0;
				if (!a_reader.Read(v)) return eof();
				id = v;
				break;
			}
			default:
				SetError(a_errorOut, "Unknown ID delta tag in Address Library");
				return false;
			}

			const std::uint64_t baseOff = (hi & 8) != 0 ? (prevOffset / ptrSz) : prevOffset;
			switch (hi & 7) {
			case 0:
				if (!a_reader.Read(offset)) return eof();
				break;
			case 1:
				offset = baseOff + 1;
				break;
			case 2: {
				std::uint8_t d = 0;
				if (!a_reader.Read(d)) return eof();
				offset = baseOff + d;
				break;
			}
			case 3: {
				std::uint8_t d = 0;
				if (!a_reader.Read(d)) return eof();
				offset = baseOff - d;
				break;
			}
			case 4: {
				std::uint16_t d = 0;
				if (!a_reader.Read(d)) return eof();
				offset = baseOff + d;
				break;
			}
			case 5: {
				std::uint16_t d = 0;
				if (!a_reader.Read(d)) return eof();
				offset = baseOff - d;
				break;
			}
			case 6: {
				std::uint16_t v = 0;
				if (!a_reader.Read(v)) return eof();
				offset = v;
				break;
			}
			case 7: {
				std::uint32_t v = 0;
				if (!a_reader.Read(v)) return eof();
				offset = v;
				break;
			}
			default:
				SetError(a_errorOut, "Unknown offset delta tag in Address Library");
				return false;
			}

			if ((hi & 8) != 0) {
				offset *= ptrSz;
			}

			entry = { id, offset };
			prevId = id;
			prevOffset = offset;
		}

		std::sort(a_out.begin(), a_out.end(), [](const AddressLibrary::Entry& a, const AddressLibrary::Entry& b) {
			return a.id < b.id;
		});
		return true;
	}
}

bool AddressLibrary::LoadForRuntime(
	std::uint16_t a_major,
	std::uint16_t a_minor,
	std::uint16_t a_build,
	std::uint16_t a_sub,
	std::string*  a_errorOut)
{
	const std::array<std::uint32_t, 4> expected{ a_major, a_minor, a_build, a_sub };

	// Skyrim 1.6+/1.7+ use "versionlib-*.bin"; Skyrim 1.5.x used "version-*.bin"
	const auto relPath1 = std::filesystem::path(std::format(
		"Data\\SKSE\\Plugins\\versionlib-{}-{}-{}-{}.bin", a_major, a_minor, a_build, a_sub));
	const auto relPath2 = std::filesystem::path(std::format(
		"Data\\SKSE\\Plugins\\version-{}-{}-{}-{}.bin", a_major, a_minor, a_build, a_sub));

	for (const auto* path : { &relPath1, &relPath2 }) {
		std::error_code ec;
		if (std::filesystem::exists(*path, ec) && !ec) {
			return Load(*path, a_errorOut, &expected);
		}
	}

	SetError(a_errorOut, std::format(
		"Address Library file not found at '{}' (install 'Address Library for SKSE Plugins' for runtime {}.{}.{}.{})",
		relPath1.string(), a_major, a_minor, a_build, a_sub));
	return false;
}

bool AddressLibrary::Load(
	const std::filesystem::path&        a_binPath,
	std::string*                        a_errorOut,
	const std::array<std::uint32_t, 4>* a_expectedVersion)
{
	m_entries.clear();
	m_format = 0;

	std::ifstream file(a_binPath, std::ios::in | std::ios::binary | std::ios::ate);
	if (!file.is_open()) {
		SetError(a_errorOut, std::format("Failed to open '{}'", a_binPath.string()));
		return false;
	}

	const auto fileSize = static_cast<std::size_t>(file.tellg());
	file.seekg(0, std::ios::beg);

	std::vector<std::uint8_t> buf(fileSize);
	if (!file.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(fileSize))) {
		SetError(a_errorOut, "Failed to read Address Library bytes");
		return false;
	}

	BufferReader                reader(buf);
	std::uint32_t               format = 0;
	std::array<std::uint32_t, 4> ver{};
	if (!reader.Read(format) || !reader.Read(ver)) {
		SetError(a_errorOut, "Address Library file is too small");
		return false;
	}

	if (format != kFormatSE && format != kFormatAE && format != kFormatDense) {
		SetError(a_errorOut, std::format(
			"Unsupported Address Library format: {} (supported: 1, 2, 5)", format));
		return false;
	}

	if (a_expectedVersion && ver != *a_expectedVersion) {
		SetError(a_errorOut, std::format(
			"Address Library version mismatch: file is {}.{}.{}.{}, runtime is {}.{}.{}.{}",
			ver[0], ver[1], ver[2], ver[3],
			(*a_expectedVersion)[0], (*a_expectedVersion)[1], (*a_expectedVersion)[2], (*a_expectedVersion)[3]));
		return false;
	}

	std::vector<Entry> entries;
	const bool         ok = (format == kFormatDense) ?
	                            ParseDense(reader, fileSize, entries, a_errorOut) :
	                            ParseDelta(reader, fileSize, entries, a_errorOut);
	if (!ok) {
		return false;
	}

	m_entries = std::move(entries);
	m_format = format;
	return true;
}

std::optional<std::uint64_t> AddressLibrary::FindOffset(std::uint64_t a_id) const noexcept
{
	if (a_id == 0) {
		return std::nullopt;  // ID 0 is never a valid Address Library ID (used as "not configured" marker)
	}

	const auto it = std::lower_bound(
		m_entries.begin(),
		m_entries.end(),
		a_id,
		[](const Entry& a_entry, std::uint64_t a_val) {
			return a_entry.id < a_val;
		});

	if (it != m_entries.end() && it->id == a_id) {
		return it->offset;
	}
	return std::nullopt;
}

std::optional<std::uint64_t> AddressLibrary::FindIdByOffset(std::uint64_t a_offset) const noexcept
{
	for (const auto& entry : m_entries) {
		if (entry.offset == a_offset) {
			return entry.id;
		}
	}
	return std::nullopt;
}

std::uintptr_t AddressLibrary::ResolveAddress(std::uintptr_t a_moduleBase, std::uint64_t a_id) const noexcept
{
	if (const auto off = FindOffset(a_id)) {
		return a_moduleBase + static_cast<std::uintptr_t>(*off);
	}
	return 0;
}
