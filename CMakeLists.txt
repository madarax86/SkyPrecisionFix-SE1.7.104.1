cmake_minimum_required(VERSION 3.25)
cmake_policy(SET CMP0141 NEW)

# Embed debug info in .obj (/Z7) and emit full .pdb at link time (/DEBUG) without mspdbsrv IPC contention
set(CMAKE_MSVC_DEBUG_INFORMATION_FORMAT "Embedded")

project(
	SkyPrecisionFix
	VERSION 1.0.0
	LANGUAGES CXX
)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Static MSVC CRT (/MT) so users never encounter VC++ Redistributable version mismatches
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

set(CORE_SOURCES
	src/AddressLibrary.cpp
	src/Hooks.cpp
	src/Logger.cpp
	src/Settings.cpp
	src/Trampoline.cpp
	src/X64Decode.cpp
)

set(CORE_HEADERS
	src/AddressLibrary.h
	src/Hooks.h
	src/Logger.h
	src/Settings.h
	src/SkyMath.h
	src/SkyrimTypes.h
	src/Trampoline.h
	src/Version.h
	src/X64Decode.h
)

add_library(
	SkyPrecisionFix
	SHARED
	${CORE_SOURCES}
	${CORE_HEADERS}
	src/main.cpp
	src/version.rc
)

target_include_directories(SkyPrecisionFix PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_compile_definitions(SkyPrecisionFix PRIVATE UNICODE _UNICODE WINVER=0x0601 _WIN32_WINNT=0x0601)
target_link_libraries(SkyPrecisionFix PRIVATE Shell32.lib Ole32.lib)

add_executable(
	SkyPrecisionFixTests
	${CORE_SOURCES}
	${CORE_HEADERS}
	tests/Tests.cpp
)

target_include_directories(SkyPrecisionFixTests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_compile_definitions(SkyPrecisionFixTests PRIVATE UNICODE _UNICODE WINVER=0x0601 _WIN32_WINNT=0x0601)
target_link_libraries(SkyPrecisionFixTests PRIVATE Shell32.lib Ole32.lib)

if (MSVC)
	foreach(tgt IN ITEMS SkyPrecisionFix SkyPrecisionFixTests)
		target_compile_options(
			${tgt}
			PRIVATE
				/W4
				/WX
				/utf-8
				/permissive-
				/Zc:preprocessor
				/EHsc
				/Z7
				"$<$<CONFIG:Release>:/O2;/Zc:inline>"
		)
		target_link_options(
			${tgt}
			PRIVATE
				"$<$<CONFIG:Release>:/DEBUG;/OPT:REF;/OPT:ICF;/INCREMENTAL:NO>"
		)
	endforeach()
endif()
