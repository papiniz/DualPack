cmake_minimum_required(VERSION 3.20)
project(DualPack VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(MSVC)
    add_compile_options(/W4 /utf-8 /permissive- /EHsc)
    add_compile_definitions(_UNICODE UNICODE WIN32_LEAN_AND_MEAN NOMINMAX _CRT_SECURE_NO_WARNINGS)
endif()

# Locate Microsoft.Web.WebView2 SDK from NuGet cache or explicit WEBVIEW2_SDK_DIR
if(NOT DEFINED WEBVIEW2_SDK_DIR)
    file(GLOB _wv2_candidates "$ENV{USERPROFILE}/.nuget/packages/microsoft.web.webview2/*")
    if(_wv2_candidates)
        list(SORT _wv2_candidates)
        list(GET _wv2_candidates -1 WEBVIEW2_SDK_DIR)
    endif()
endif()

if(EXISTS "${WEBVIEW2_SDK_DIR}/build/native/include/WebView2.h")
    message(STATUS "Found WebView2 SDK: ${WEBVIEW2_SDK_DIR}")
    set(DUALPACK_HAS_WEBVIEW2 TRUE)
else()
    message(WARNING "WebView2 SDK not found. Main GUI target will be skipped unless WEBVIEW2_SDK_DIR is provided.")
    set(DUALPACK_HAS_WEBVIEW2 FALSE)
endif()

set(DUALPACK_CORE_SOURCES
    src/core/Json.cpp
    src/core/Paths.cpp
    src/crypto/CryptoEngine.cpp
    src/crypto/KeyManager.cpp
    src/compression/Compressor.cpp
    src/pe/PeAnalyzer.cpp
    src/pe/PeSectionBuilder.cpp
    src/vm/CustomVm.cpp
    src/packaging/PackageFormat.cpp
    src/process/ProcessManager.cpp
    src/protection/ProtectionConfig.cpp
    src/protection/EnvironmentAssessment.cpp
    src/protection/DebuggerAssessment.cpp
    src/protection/BlacklistEvaluator.cpp
    src/protection/PlatformSecurity.cpp
    src/protection/WindowsVersionEngine.cpp
    src/protection/NetworkCheck.cpp
    src/protection/SingleInstanceEngine.cpp
    src/protection/MemoryIntegrity.cpp
    src/protection/BinarySignatureDatabase.cpp
    src/protection/DriverIdentity.cpp
    src/protection/IntegrityEngine.cpp
    src/protection/EventBus.cpp
    src/protection/PlaceholderEngine.cpp
    src/protection/PresetManager.cpp
    src/protection/WebhookEngine.cpp
    src/protection/ProcessSecurityPolicy.cpp
    src/protection/ProcessAccessAudit.cpp
    src/protection/ProcessProtection.cpp
    src/protection/ProcessIntegrityMonitor.cpp
    src/protection/KernelDriverClient.cpp
    src/protection/ProtectionOrchestrator.cpp
    src/logging/Logger.cpp
)

set(DUALPACK_CORE_LIBS
    bcrypt
    cabinet
    crypt32
    wintrust
    version
    shlwapi
    shell32
    advapi32
    user32
    ole32
    psapi
    winhttp
)

# Core library (/MD) for DualPack GUI, CLI, and Tests
add_library(dualpack_core STATIC ${DUALPACK_CORE_SOURCES})
target_include_directories(dualpack_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(dualpack_core PUBLIC ${DUALPACK_CORE_LIBS})

# Static CRT (/MT) core library exclusively for zero-dependency DualPackRuntime.exe
add_library(dualpack_core_static STATIC ${DUALPACK_CORE_SOURCES})
target_include_directories(dualpack_core_static PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(dualpack_core_static PUBLIC ${DUALPACK_CORE_LIBS})
if(MSVC)
    set_target_properties(dualpack_core_static PROPERTIES
        MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>"
    )
endif()

# Bundler library (Metadata, Compatibility, Security Diagnostics, Process, BundlerEngine, Storage)
add_library(dualpack_bundler STATIC
    src/metadata/MetadataEditor.cpp
    src/metadata/IconEditor.cpp
    src/security/CodeSigner.cpp
    src/security/IntegrityVerifier.cpp
    src/security/CompatibilityEngine.cpp
    src/storage/HistoryStore.cpp
    src/bundler/BundlerEngine.cpp
    src/runtime/RuntimeEngine.cpp
)

target_link_libraries(dualpack_bundler PUBLIC dualpack_core ncrypt)

# Standalone Runtime Stub EXE (/MT static CRT, zero external VCRUNTIME140/MSVCP140 dependency)
add_executable(DualPackRuntime WIN32
    src/runtime/RuntimeEngine.cpp
    runtime/main.cpp
    resources/runtime.rc
)
target_link_libraries(DualPackRuntime PRIVATE dualpack_core_static)
set_target_properties(DualPackRuntime PROPERTIES
    OUTPUT_NAME "DualPackRuntime"
)
if(MSVC)
    set_target_properties(DualPackRuntime PROPERTIES
        MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>"
    )
    target_link_options(DualPackRuntime PRIVATE $<$<CONFIG:Release>:/DEBUG:NONE>)
endif()

# Main WebView2 GUI Application
if(DUALPACK_HAS_WEBVIEW2)
    add_executable(DualPack WIN32
        src/app/MainWindow.cpp
        src/app/WebViewHost.cpp
        src/app/BridgeController.cpp
        src/app/main.cpp
        resources/app.rc
    )
    target_include_directories(DualPack PRIVATE
        "${WEBVIEW2_SDK_DIR}/build/native/include"
    )
    target_link_libraries(DualPack PRIVATE
        dualpack_bundler
        "${WEBVIEW2_SDK_DIR}/build/native/x64/WebView2LoaderStatic.lib"
        dwmapi
        comctl32
    )
    add_dependencies(DualPack DualPackRuntime)

    # Copy UI assets & runtime stub alongside DualPack.exe after build
    add_custom_command(TARGET DualPack POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_directory
            "${CMAKE_CURRENT_SOURCE_DIR}/ui"
            "$<TARGET_FILE_DIR:DualPack>/ui"
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "$<TARGET_FILE:DualPackRuntime>"
            "$<TARGET_FILE_DIR:DualPack>/DualPackRuntime.exe"
    )
endif()

# Headless CLI Builder & Verifier
add_executable(DualPackCLI
    cli/main.cpp
)
target_link_libraries(DualPackCLI PRIVATE dualpack_bundler)
add_dependencies(DualPackCLI DualPackRuntime)

# Benign test payload executables & plugin DLL for real integration tests
add_executable(test_payload_a tests/payloads/test_payload_a.cpp)
add_executable(test_payload_b tests/payloads/test_payload_b.cpp)
add_library(test_plugin SHARED tests/payloads/test_plugin.cpp)

# Automated test suite
enable_testing()
add_executable(dualpack_tests
    tests/test_main.cpp
    tests/test_crypto.cpp
    tests/test_vm.cpp
    tests/test_pe.cpp
    tests/test_packaging.cpp
    tests/test_protection.cpp
    tests/test_advanced_protection.cpp
    tests/test_process_protection.cpp
    tests/test_bundler_runtime.cpp
)
target_link_libraries(dualpack_tests PRIVATE dualpack_bundler ws2_32)
target_include_directories(dualpack_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_definitions(dualpack_tests PRIVATE
    DUALPACK_BUILD_DIR="$<TARGET_FILE_DIR:dualpack_tests>"
    DUALPACK_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}"
)
add_dependencies(dualpack_tests DualPackRuntime DualPackCLI test_payload_a test_payload_b test_plugin)
add_test(NAME DualPackSuite COMMAND dualpack_tests)

# Optional Windows x64 Kernel Protection Driver (DualPackProtector.sys)
# Built automatically when Windows Driver Kit (WDK) 10 is present on the host.
set(DP_WDK_ROOT "C:/Program Files (x86)/Windows Kits/10")
set(DP_WDK_VERSION "")
if(EXISTS "${DP_WDK_ROOT}/Include")
    file(GLOB DP_WDK_CANDIDATES RELATIVE "${DP_WDK_ROOT}/Include" "${DP_WDK_ROOT}/Include/10.*")
    list(SORT DP_WDK_CANDIDATES ORDER DESCENDING)
    foreach(cand ${DP_WDK_CANDIDATES})
        if(EXISTS "${DP_WDK_ROOT}/Include/${cand}/km/ntddk.h" AND EXISTS "${DP_WDK_ROOT}/Lib/${cand}/km/x64/ntoskrnl.lib")
            set(DP_WDK_VERSION "${cand}")
            break()
        endif()
    endforeach()
endif()

if(DP_WDK_VERSION)
    message(STATUS "DualPack: WDK ${DP_WDK_VERSION} detected — enabling optional DualPackProtector.sys build")
    set(DP_WDK_INC_KM "${DP_WDK_ROOT}/Include/${DP_WDK_VERSION}/km")
    set(DP_WDK_INC_SHARED "${DP_WDK_ROOT}/Include/${DP_WDK_VERSION}/shared")
    set(DP_WDK_INC_CRT "${DP_WDK_ROOT}/Include/${DP_WDK_VERSION}/km/crt")
    set(DP_WDK_LIB_KM "${DP_WDK_ROOT}/Lib/${DP_WDK_VERSION}/km/x64")

    set(DP_DRIVER_SRC "${CMAKE_CURRENT_SOURCE_DIR}/driver/DualPackProtector.c")
    set(DP_DRIVER_HDR "${CMAKE_CURRENT_SOURCE_DIR}/driver/DualPackProtectorShared.h")
    set(DP_DRIVER_OBJ "${CMAKE_CURRENT_BINARY_DIR}/DualPackProtector_$<CONFIG>.obj")
    set(DP_DRIVER_SYS "${CMAKE_CURRENT_BINARY_DIR}/$<CONFIG>/DualPackProtector.sys")

    get_filename_component(DP_MSVC_BIN_DIR "${CMAKE_CXX_COMPILER}" DIRECTORY)
    set(DP_CL_EXE "${CMAKE_CXX_COMPILER}")
    set(DP_LINK_EXE "${DP_MSVC_BIN_DIR}/link.exe")

    add_custom_command(
        OUTPUT "${DP_DRIVER_OBJ}"
        COMMAND "${DP_CL_EXE}"
            /nologo /TC /c /kernel /GS /guard:cf /W4 /WX- /O2 /Oi /Gy
            /D_AMD64_ /DAMD64 /DNTDDI_VERSION=0x0A000008 /D_WIN32_WINNT=0x0A00
            "/I${DP_WDK_INC_KM}"
            "/I${DP_WDK_INC_SHARED}"
            "/I${DP_WDK_INC_CRT}"
            "/I${CMAKE_CURRENT_SOURCE_DIR}/driver"
            "/Fo${DP_DRIVER_OBJ}"
            "${DP_DRIVER_SRC}"
        DEPENDS "${DP_DRIVER_SRC}" "${DP_DRIVER_HDR}"
        COMMENT "Compiling optional DualPackProtector.sys (WDM x64 kernel driver)"
        VERBATIM
    )

    add_custom_command(
        OUTPUT "${DP_DRIVER_SYS}"
        COMMAND "${DP_LINK_EXE}"
            /nologo /DRIVER /SUBSYSTEM:NATIVE /ENTRY:DriverEntry
            /INTEGRITYCHECK /GUARD:CF /OPT:REF /OPT:ICF /RELEASE /MACHINE:X64
            /NODEFAULTLIB
            "/LIBPATH:${DP_WDK_LIB_KM}"
            ntoskrnl.lib wdmsec.lib BufferOverflowFastFailK.lib
            "/OUT:${DP_DRIVER_SYS}"
            "${DP_DRIVER_OBJ}"
        DEPENDS "${DP_DRIVER_OBJ}"
        COMMENT "Linking optional DualPackProtector.sys (/DRIVER /INTEGRITYCHECK /GUARD:CF)"
        VERBATIM
    )

    add_custom_target(DualPackProtector ALL DEPENDS "${DP_DRIVER_SYS}")
endif()
