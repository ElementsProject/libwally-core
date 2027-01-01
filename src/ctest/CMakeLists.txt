

add_executable(test_bech32 test_bech32.c)
target_include_directories(test_bech32 PRIVATE ${CMAKE_BINARY_DIR})
target_link_libraries(test_bech32 PRIVATE wallycore)
add_test(test_bech32 test_bech32)

if(NOT WIN32)
    add_executable(test_clear test_clear.c)
    target_include_directories(test_clear PRIVATE ${CMAKE_BINARY_DIR} $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/src> $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/src/secp256k1/include>)
    target_link_libraries(test_clear PRIVATE wallycore pthread)
    add_test(test_clear test_clear)
endif()

add_executable(test_coinselection test_coinselection.c)
target_include_directories(test_coinselection PRIVATE ${CMAKE_BINARY_DIR})
target_link_libraries(test_coinselection PRIVATE wallycore)
add_test(test_coinselection test_coinselection)

add_executable(test_descriptor test_descriptor.c)
target_include_directories(test_descriptor PRIVATE ${CMAKE_BINARY_DIR})
target_link_libraries(test_descriptor PRIVATE wallycore)
add_test(test_descriptor test_descriptor)

# uses internal symbols: requires WALLYCORE_EXPORT_ALL if built as a shared library
if(WALLYCORE_EXPORT_ALL OR NOT BUILD_SHARED_LIBS)
    add_executable(test_miniscript_decode test_miniscript_decode.c ../miniscript_decode.c ../script_iter.c)
    target_include_directories(test_miniscript_decode PRIVATE ${CMAKE_BINARY_DIR} $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/src> $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/src/secp256k1/include>)
    target_compile_definitions(test_miniscript_decode PRIVATE WALLY_EXPORT_ALL=1)
    target_link_libraries(test_miniscript_decode PRIVATE wallycore)
    add_test(test_miniscript_decode test_miniscript_decode)
endif()

# uses internal symbols: requires WALLYCORE_EXPORT_ALL if built as a shared library
if(WALLYCORE_EXPORT_ALL OR NOT BUILD_SHARED_LIBS)
    add_executable(test_miniscript_satisfy test_miniscript_satisfy.c ../miniscript_satisfy.c ../miniscript_decode.c ../script_iter.c)
    target_include_directories(test_miniscript_satisfy PRIVATE ${CMAKE_BINARY_DIR} $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/src> $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/src/secp256k1/include>)
    target_compile_definitions(test_miniscript_satisfy PRIVATE WALLY_EXPORT_ALL=1)
    target_link_libraries(test_miniscript_satisfy PRIVATE wallycore)
    add_test(test_miniscript_satisfy test_miniscript_satisfy)
endif()

if(WALLYCORE_BUILD_ELEMENTS)
    add_executable(test_elements_tx test_elements_tx.c)
    target_include_directories(test_elements_tx PRIVATE ${CMAKE_BINARY_DIR})
    target_link_libraries(test_elements_tx PRIVATE wallycore)
    add_test(test_elements_tx test_elements_tx)
endif()

add_executable(test_psbt test_psbt.c)
target_include_directories(test_psbt PRIVATE ${CMAKE_BINARY_DIR})
target_link_libraries(test_psbt PRIVATE wallycore)
add_test(test_psbt test_psbt)

add_executable(test_psbt_limits test_psbt_limits.c)
target_include_directories(test_psbt_limits PRIVATE ${CMAKE_BINARY_DIR})
target_link_libraries(test_psbt_limits PRIVATE wallycore)
add_test(test_psbt_limits test_psbt_limits)

# TODO: Requires static linking or exposing scriptint_from_bytes w/WALLY_INTERNAL_API
#add_executable(test_script test_script.c)
#target_include_directories(test_script PRIVATE ${CMAKE_BINARY_DIR} $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/src>)
#target_link_libraries(test_script PRIVATE wallycore)
#add_test(test_script test_script)

add_executable(test_script_iter test_script_iter.c ../script_iter.c)
target_include_directories(test_script_iter PRIVATE ${CMAKE_BINARY_DIR} $<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/src>)
target_link_libraries(test_script_iter PRIVATE wallycore)
add_test(test_script_iter test_script_iter)

add_executable(test_tx test_tx.c)
target_include_directories(test_tx PRIVATE ${CMAKE_BINARY_DIR})
target_link_libraries(test_tx PRIVATE wallycore)
add_test(test_tx test_tx)
