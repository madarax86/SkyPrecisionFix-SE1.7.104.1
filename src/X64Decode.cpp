// Copyright (c) 2026 Ryan Zabcik
// SPDX-License-Identifier: MIT

#include "X64Decode.h"

#include <algorithm>
#include <cstring>

namespace X64Decode
{
	namespace
	{
		bool IsLegacyPrefix(std::uint8_t a_byte) noexcept
		{
			switch (a_byte) {
			case 0x26:
			case 0x2E:
			case 0x36:
			case 0x3E:
			case 0x64:
			case 0x65:
			case 0x66:
			case 0x67:
			case 0xF0:
			case 0xF2:
			case 0xF3:
				return true;
			default:
				return false;
			}
		}

		bool TwoByteHasNoModRM(std::uint8_t a_op2) noexcept
		{
			if (a_op2 >= 0x80 && a_op2 <= 0x8F) {
				return true;  // Jcc rel32
			}
			if (a_op2 >= 0xC8 && a_op2 <= 0xCF) {
				return true;  // BSWAP reg
			}
			switch (a_op2) {
			case 0x05:  // SYSCALL
			case 0x06:  // CLTS
			case 0x07:  // SYSRET
			case 0x08:  // INVD
			case 0x09:  // WBINVD
			case 0x0B:  // UD2
			case 0x30:  // WRMSR
			case 0x31:  // RDTSC
			case 0x32:  // RDMSR
			case 0x33:  // RDPMC
			case 0x34:  // SYSENTER
			case 0x35:  // SYSEXIT
			case 0x37:  // GETSEC
			case 0x77:  // EMMS
			case 0xA0:  // PUSH FS
			case 0xA1:  // POP FS
			case 0xA2:  // CPUID
			case 0xA8:  // PUSH GS
			case 0xA9:  // POP GS
			case 0xAA:  // RSM
				return true;
			default:
				return false;
			}
		}

		std::size_t TwoByteImmSize(std::uint8_t a_op2, bool a_opSize16, bool a_pref66, bool a_prefF2, std::uint8_t a_modrm) noexcept
		{
			if (a_op2 >= 0x80 && a_op2 <= 0x8F) {
				return a_opSize16 ? 2 : 4;
			}
			switch (a_op2) {
			case 0x70:
			case 0x71:
			case 0x72:
			case 0x73:
			case 0xA4:
			case 0xAC:
			case 0xBA:
			case 0xC2:
			case 0xC4:
			case 0xC5:
			case 0xC6:
				return 1;
			case 0x78:
				if (((a_modrm >> 6) & 3) == 3 && (a_pref66 || a_prefF2)) {
					return 2;  // EXTRQ / INSERTQ imm8, imm8
				}
				return 0;
			default:
				return 0;
			}
		}
	}

	DecodedInst DecodeOne(
		const std::uint8_t* a_code,
		std::size_t         a_maxBytes,
		std::uintptr_t      a_runtimeAddr) noexcept
	{
		DecodedInst out{};
		if (!a_code || a_maxBytes == 0) {
			return out;
		}

		const std::size_t limit = std::min<std::size_t>(a_maxBytes, 15);
		std::size_t       pos = 0;

		bool opSize16 = false;
		bool addrSize32 = false;
		bool pref66 = false;
		bool prefF2 = false;

		while (pos < limit && IsLegacyPrefix(a_code[pos])) {
			if (a_code[pos] == 0x66) {
				opSize16 = true;
				pref66 = true;
			} else if (a_code[pos] == 0x67) {
				addrSize32 = true;
			} else if (a_code[pos] == 0xF2) {
				prefF2 = true;
			}
			++pos;
		}

		bool rexW = false;
		while (pos < limit && (a_code[pos] & 0xF0) == 0x40) {
			rexW = (a_code[pos] & 0x08) != 0;
			opSize16 = rexW ? false : opSize16;
			++pos;
		}

		if (pos >= limit) {
			return out;
		}

		bool        hasModRM = false;
		std::size_t immSize = 0;
		bool        checkGroup3Imm = false;
		bool        group3IsWord = false;
		bool        check0F78 = false;

		const std::uint8_t op = a_code[pos++];

		// Handle VEX 2-byte (C5) and 3-byte (C4) prefixes in 64-bit mode
		if (op == 0xC5 || op == 0xC4) {
			std::uint8_t mapSelect = 1;
			if (op == 0xC5) {
				if (pos >= limit) return out;
				++pos;  // VEX byte 1
				mapSelect = 1;
			} else {
				if (pos + 1 >= limit) return out;
				mapSelect = a_code[pos] & 0x1F;
				pos += 2;  // VEX bytes 1 & 2
			}
			if (pos >= limit) return out;
			const std::uint8_t vexOp = a_code[pos++];
			if (mapSelect == 1 && vexOp == 0x77) {
				// VZEROUPPER / VZEROALL
				hasModRM = false;
				immSize = 0;
			} else {
				hasModRM = true;
				if (mapSelect == 3) {
					immSize = 1;  // 0F 3A map
				} else if (mapSelect == 1) {
					if ((vexOp >= 0x70 && vexOp <= 0x73) || vexOp == 0xC2 ||
						vexOp == 0xC4 || vexOp == 0xC5 || vexOp == 0xC6) {
						immSize = 1;
					}
				}
			}
		} else if (op == 0x0F) {
			if (pos >= limit) return out;
			const std::uint8_t op2 = a_code[pos++];
			if (op2 == 0x38) {
				if (pos >= limit) return out;
				++pos;  // op3
				hasModRM = true;
				immSize = 0;
			} else if (op2 == 0x3A) {
				if (pos >= limit) return out;
				++pos;  // op3
				hasModRM = true;
				immSize = 1;
			} else {
				hasModRM = !TwoByteHasNoModRM(op2);
				if (op2 == 0x78) {
					check0F78 = true;
				} else {
					immSize = TwoByteImmSize(op2, opSize16, pref66, prefF2, 0);
				}
			}
		} else {
			// 1-byte opcode
			if (op < 0x40) {
				const std::uint8_t low = op & 0x07;
				if (low <= 3) {
					hasModRM = true;
				} else if (low == 4) {
					immSize = 1;
				} else if (low == 5) {
					immSize = opSize16 ? 2 : 4;
				}
			} else if (op >= 0x50 && op <= 0x5F) {
				// PUSH/POP reg
			} else if (op == 0x63) {
				hasModRM = true;
			} else if (op == 0x68) {
				immSize = opSize16 ? 2 : 4;
			} else if (op == 0x69) {
				hasModRM = true;
				immSize = opSize16 ? 2 : 4;
			} else if (op == 0x6A) {
				immSize = 1;
			} else if (op == 0x6B) {
				hasModRM = true;
				immSize = 1;
			} else if (op >= 0x6C && op <= 0x6F) {
				// INS/OUTS
			} else if (op >= 0x70 && op <= 0x7F) {
				immSize = 1;
			} else if (op == 0x80 || op == 0x82 || op == 0x83) {
				hasModRM = true;
				immSize = 1;
			} else if (op == 0x81) {
				hasModRM = true;
				immSize = opSize16 ? 2 : 4;
			} else if (op >= 0x84 && op <= 0x8F) {
				hasModRM = true;
			} else if (op >= 0x90 && op <= 0x9F) {
				// 1-byte instructions
			} else if (op >= 0xA0 && op <= 0xA3) {
				immSize = addrSize32 ? 4 : 8;
			} else if (op >= 0xA4 && op <= 0xA7) {
				// string ops
			} else if (op == 0xA8) {
				immSize = 1;
			} else if (op == 0xA9) {
				immSize = opSize16 ? 2 : 4;
			} else if (op >= 0xAA && op <= 0xAF) {
				// string ops
			} else if (op >= 0xB0 && op <= 0xB7) {
				immSize = 1;
			} else if (op >= 0xB8 && op <= 0xBF) {
				immSize = rexW ? 8 : (opSize16 ? 2 : 4);
			} else if (op == 0xC0 || op == 0xC1) {
				hasModRM = true;
				immSize = 1;
			} else if (op == 0xC2) {
				immSize = 2;
				out.isRet = true;
			} else if (op == 0xC3) {
				out.isRet = true;
			} else if (op == 0xC6) {
				hasModRM = true;
				immSize = 1;
			} else if (op == 0xC7) {
				hasModRM = true;
				immSize = opSize16 ? 2 : 4;
			} else if (op == 0xC8) {
				immSize = 3;
			} else if (op == 0xC9 || op == 0xCB || op == 0xCC || op == 0xCE || op == 0xCF) {
				// LEAVE / RETF / INT3 / INTO / IRET
			} else if (op == 0xCA) {
				immSize = 2;
			} else if (op == 0xCD) {
				immSize = 1;
			} else if (op >= 0xD0 && op <= 0xD3) {
				hasModRM = true;
			} else if (op == 0xD7) {
				// XLAT
			} else if (op >= 0xD8 && op <= 0xDF) {
				hasModRM = true;
			} else if (op >= 0xE0 && op <= 0xE7) {
				immSize = 1;
			} else if (op == 0xE8) {
				immSize = 4;
				out.isRelCall = true;
				out.dispOffset = static_cast<std::uint8_t>(pos);
			} else if (op == 0xE9) {
				immSize = 4;
				out.isRelJmp = true;
				out.dispOffset = static_cast<std::uint8_t>(pos);
			} else if (op == 0xEB) {
				immSize = 1;
				out.isRelJmp = true;
			} else if (op >= 0xEC && op <= 0xEF) {
				// IN/OUT DX
			} else if (op == 0xF1 || op == 0xF4 || op == 0xF5 || (op >= 0xF8 && op <= 0xFD)) {
				// 1-byte
			} else if (op == 0xF6) {
				hasModRM = true;
				checkGroup3Imm = true;
				group3IsWord = false;
			} else if (op == 0xF7) {
				hasModRM = true;
				checkGroup3Imm = true;
				group3IsWord = true;
			} else if (op == 0xFE || op == 0xFF) {
				hasModRM = true;
			} else {
				return out;
			}
		}

		bool         ripRel = false;
		std::uint8_t ripDispPos = 0;

		if (hasModRM) {
			if (pos >= limit) return out;
			const std::uint8_t modrm = a_code[pos++];
			const std::uint8_t mod = (modrm >> 6) & 0x03;
			const std::uint8_t reg = (modrm >> 3) & 0x07;
			const std::uint8_t rm = modrm & 0x07;

			if (checkGroup3Imm && reg <= 1) {
				immSize = group3IsWord ? (opSize16 ? 2 : 4) : 1;
			}
			if (check0F78) {
				immSize = TwoByteImmSize(0x78, opSize16, pref66, prefF2, modrm);
			}

			if (mod != 3) {
				if (rm == 4) {
					if (pos >= limit) return out;
					const std::uint8_t sib = a_code[pos++];
					const std::uint8_t base = sib & 0x07;
					if (mod == 0 && base == 5) {
						pos += 4;  // disp32 without base (not RIP-relative)
					} else if (mod == 1) {
						pos += 1;
					} else if (mod == 2) {
						pos += 4;
					}
				} else if (mod == 0 && rm == 5) {
					ripRel = true;
					ripDispPos = static_cast<std::uint8_t>(pos);
					pos += 4;
				} else if (mod == 1) {
					pos += 1;
				} else if (mod == 2) {
					pos += 4;
				}
			}
		}

		pos += immSize;
		if (pos > limit) {
			return DecodedInst{};
		}

		out.length = static_cast<std::uint8_t>(pos);
		const std::uintptr_t nextRip = a_runtimeAddr + pos;

		if (ripRel) {
			std::int32_t disp = 0;
			std::memcpy(&disp, a_code + ripDispPos, sizeof(disp));
			out.hasRipDisp32 = true;
			out.dispOffset = ripDispPos;
			out.ripTarget = static_cast<std::uintptr_t>(
				static_cast<std::intptr_t>(nextRip) + static_cast<std::intptr_t>(disp));
		}

		if (out.isRelCall || (out.isRelJmp && immSize == 4)) {
			std::int32_t disp = 0;
			std::memcpy(&disp, a_code + out.dispOffset, sizeof(disp));
			out.branchTarget = static_cast<std::uintptr_t>(
				static_cast<std::intptr_t>(nextRip) + static_cast<std::intptr_t>(disp));
		}

		return out;
	}
}
