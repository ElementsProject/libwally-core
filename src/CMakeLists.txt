file(
    GLOB ccan_srcs
    RELATIVE ${CMAKE_CURRENT_SOURCE_DIR}
    "ccan/ccan/base64/*.[ch]"
    "ccan/ccan/build_assert/*.h"
    "ccan/ccan/compiler/*.h"
    "ccan/ccan/crypto/sha256/*.[ch]"
    "ccan/ccan/crypto/sha512/*.[ch]"
    "ccan/ccan/crypto/ripemd160/*.[ch]"
    "ccan/ccan/endian/*.h"
    "ccan/ccan/str/hex/*.[ch]"
)
file(
    GLOB wallycore_srcs
    RELATIVE ${CMAKE_CURRENT_SOURCE_DIR}
    "*.[ch]"
)
list(REMOVE_ITEM ccan_srcs ccan/ccan/crypto/sha256/sha256_sse4.c)
message("ccan_srcs: ${ccan_srcs}")
file(
    GLOB wallycore_public_headers
    RELATIVE ${CMAKE_CURRENT_SOURCE_DIR}
    "${CMAKE_SOURCE_DIR}/include/*.h"
    "${CMAKE_SOURCE_DIR}/include/*.hpp"
)

# wallycore
add_library(wallycore)
target_sources(wallycore PRIVATE ${ccan_srcs} ${wallycore_srcs})
set_target_properties(wallycore PROPERTIES PUBLIC_HEADER "${wallycore_public_headers}")
target_include_directories(
    wallycore
    PUBLIC $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}> $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/include> $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
    PRIVATE ${CMAKE_BINARY_DIR} ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_CURRENT_SOURCE_DIR}/ccan
)
target_link_libraries(wallycore PUBLIC secp256k1)
# Resolve symbols at load time: resolving lazily bound symbols on their
# first call saves the vector registers, which may hold secrets, to the stack
include(CheckCCompilerFlag)
include(CheckCSourceCompiles)
include(CheckLinkerFlag)
check_linker_flag(C "-Wl,-z,now" WALLYCORE_HAVE_LINK_Z_NOW)
if(WALLYCORE_HAVE_LINK_Z_NOW)
    target_link_options(wallycore PRIVATE -Wl,-z,now)
endif()

# The arm NEON scrypt code assigns between vector types, as configure.ac allows
check_c_compiler_flag("-flax-vector-conversions" WALLYCORE_HAVE_LAX_VECTOR_CONVERSIONS)
if(WALLYCORE_HAVE_LAX_VECTOR_CONVERSIONS)
    target_compile_options(wallycore PRIVATE -flax-vector-conversions)
endif()

# Non-debug builds: Optimise and harden if the toolchain supports it
check_c_compiler_flag("-fstack-protector-strong" WALLYCORE_HAVE_STACK_PROTECTOR)
if(WALLYCORE_HAVE_STACK_PROTECTOR)
    target_compile_options(wallycore PRIVATE $<$<NOT:$<CONFIG:Debug>>:-fstack-protector-strong>)
endif()
# Some toolchains pre-define _FORTIFY_SOURCE, sometimes at a higher level
set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)
check_c_source_compiles(
    "#if !defined(_FORTIFY_SOURCE)\n#error \"_FORTIFY_SOURCE is not predefined\"\n#endif\nint main(void) { return 0; }"
    WALLYCORE_HAVE_FORTIFY_SOURCE
)
set(CMAKE_TRY_COMPILE_TARGET_TYPE EXECUTABLE)
if(NOT WALLYCORE_HAVE_FORTIFY_SOURCE)
    check_c_compiler_flag("-D_FORTIFY_SOURCE=2" WALLYCORE_HAVE_FORTIFY_SOURCE_FLAG)
    if(WALLYCORE_HAVE_FORTIFY_SOURCE_FLAG)
        target_compile_options(wallycore PRIVATE $<$<NOT:$<CONFIG:Debug>>:-D_FORTIFY_SOURCE=2>)
    endif()
endif()
# Complete the full RELRO started by -Wl,-z,now above
check_linker_flag(C "-Wl,-z,relro" WALLYCORE_HAVE_LINK_Z_RELRO)
if(WALLYCORE_HAVE_LINK_Z_RELRO)
    target_link_options(wallycore PRIVATE $<$<NOT:$<CONFIG:Debug>>:-Wl,-z,relro>)
endif()

# The public headers export the wally API when building the library, and
# internal.h hides everything else unless every symbol is exported
if(WALLYCORE_EXPORT_ALL)
    target_compile_definitions(wallycore PRIVATE WALLY_EXPORT_ALL=1)
else()
    set_target_properties(wallycore PROPERTIES C_VISIBILITY_PRESET hidden)
endif()
target_compile_definitions(wallycore PRIVATE WALLY_CORE_BUILD=1)

if(WALLYCORE_BUILD_ELEMENTS)
    target_compile_definitions(wallycore PRIVATE BUILD_ELEMENTS)
endif()

if(WALLYCORE_MINIMAL)
    target_compile_definitions(wallycore PRIVATE BUILD_MINIMAL)
endif()

if(WALLYCORE_ENABLE_WASM)
    target_compile_definitions(wallycore PRIVATE WASM_BUILD=1)
endif()

if(WALLYCORE_ENABLE_SWIG_JAVA)
    # Generate the JNI wrapper and Wally.java as the autotools build does
    find_package(SWIG REQUIRED)
    find_package(JNI)
    if(NOT JAVA_INCLUDE_PATH)
        message(FATAL_ERROR "jni.h not found, set JAVA_INCLUDE_PATH")
    endif()
    find_program(WALLYCORE_SED NAMES gsed sed REQUIRED)
    set(swig_java_dir ${CMAKE_CURRENT_BINARY_DIR}/swig_java)
    set(swig_java_wrap ${swig_java_dir}/swig_java_wrap.c)
    if(WALLYCORE_BUILD_ELEMENTS)
        set(swig_java_defs -DBUILD_ELEMENTS=1)
        set(swig_java_post_args elements)
    endif()
    add_custom_command(
        OUTPUT ${swig_java_wrap} ${swig_java_dir}/src/com/blockstream/libwally/Wally.java
        COMMAND ${CMAKE_COMMAND} -E make_directory ${swig_java_dir}
        COMMAND ${SWIG_EXECUTABLE} -java -noproxy -package com.blockstream.libwally ${swig_java_defs}
                -I${CMAKE_CURRENT_SOURCE_DIR} -outdir ${swig_java_dir} -o ${swig_java_wrap} swig_java/swig.i
        COMMAND ${WALLYCORE_SED} -i -e "s/wallycoreJNI/Wally/g"
                -e "s/ = (char \\*) (\\*jenv)->Get/ = (unsigned char \\*) (\\*jenv)->Get/g" ${swig_java_wrap}
        # swigjavapost.sh expects the .java_in files next to the generated sources
        COMMAND ${CMAKE_COMMAND} -E copy swig_java/jni_extra.java_in swig_java/jni_elements_extra.java_in ${swig_java_dir}
        COMMAND ${CMAKE_COMMAND} -E chdir ${CMAKE_CURRENT_BINARY_DIR}
                ${CMAKE_SOURCE_DIR}/tools/swigjavapost.sh ${WALLYCORE_SED} ${swig_java_post_args}
        DEPENDS swig_java/swig.i swig_java/jni_extra.java_in swig_java/jni_elements_extra.java_in
        WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
        VERBATIM
    )
    target_sources(wallycore PRIVATE ${swig_java_wrap})
    target_include_directories(wallycore PRIVATE ${JAVA_INCLUDE_PATH})
    # The NDK's jni.h needs no jni_md.h, so FindJNI leaves this NOTFOUND
    if(JAVA_INCLUDE_PATH2)
        target_include_directories(wallycore PRIVATE ${JAVA_INCLUDE_PATH2})
    endif()
    target_compile_definitions(wallycore PRIVATE SWIG_JAVA_BUILD=1)
    # The generated code type-puns
    check_c_compiler_flag("-fno-strict-aliasing" WALLYCORE_HAVE_NO_STRICT_ALIASING)
    if(WALLYCORE_HAVE_NO_STRICT_ALIASING)
        set_source_files_properties(${swig_java_wrap} PROPERTIES COMPILE_OPTIONS -fno-strict-aliasing)
    endif()
endif()

if(WALLYCORE_ENABLE_PSA_CRYPTO)
    find_library(WALLYCORE_PSA_CRYPTO_LIB NAMES tfpsacrypto mbedcrypto REQUIRED)
    target_link_libraries(wallycore PUBLIC ${WALLYCORE_PSA_CRYPTO_LIB})
endif()

if(WALLYCORE_ENABLE_COVERAGE)
    target_compile_options(wallycore PRIVATE "$<$<CONFIG:Debug>:--coverage>")
    target_link_options(wallycore PUBLIC "$<$<CONFIG:Debug>:--coverage>")
endif()

if(NOT WALLYCORE_INSTALL)
    return()
endif()

# install directives
include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

set(LIB_CMAKE_INSTALL_DIR ${CMAKE_INSTALL_LIBDIR}/cmake/wallycore)

configure_package_config_file(
    ${CMAKE_SOURCE_DIR}/cmake/wallycore-config.cmake.in "${CMAKE_CURRENT_BINARY_DIR}/wallycore-config.cmake"
    INSTALL_DESTINATION ${LIB_CMAKE_INSTALL_DIR}
    PATH_VARS LIB_CMAKE_INSTALL_DIR
)
write_basic_package_version_file(
    wallycore-config-version.cmake
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion
)

# pkg-config file: unlike autotools, secp is a separate library here
set(prefix ${CMAKE_INSTALL_PREFIX})
set(exec_prefix \${prefix})
set(libdir ${CMAKE_INSTALL_FULL_LIBDIR})
set(includedir ${CMAKE_INSTALL_FULL_INCLUDEDIR})
set(PACKAGE_VERSION ${PROJECT_VERSION})
set(LIBS -lsecp256k1)
if(WALLYCORE_ENABLE_PSA_CRYPTO)
    string(APPEND LIBS " ${WALLYCORE_PSA_CRYPTO_LIB}")
endif()
configure_file(wallycore.pc.in wallycore.pc @ONLY)
install(FILES "${CMAKE_CURRENT_BINARY_DIR}/wallycore.pc" DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig)

install(FILES "${CMAKE_CURRENT_BINARY_DIR}/wallycore-config.cmake"
              "${CMAKE_CURRENT_BINARY_DIR}/wallycore-config-version.cmake" DESTINATION ${LIB_CMAKE_INSTALL_DIR}
)
install(
    TARGETS wallycore
    EXPORT "wallycore-target"
    COMPONENT wallycore
    RUNTIME EXCLUDE_FROM_ALL
    OBJECTS EXCLUDE_FROM_ALL
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    PUBLIC_HEADER DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
)
install(
    EXPORT "wallycore-target"
    DESTINATION ${LIB_CMAKE_INSTALL_DIR}
    NAMESPACE wallycore::
    FILE "wallycore-targets.cmake"
)
