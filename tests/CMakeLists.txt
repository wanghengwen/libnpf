add_subdirectory(unit)
add_subdirectory(fuzz)
add_subdirectory(api)

if(TARGET npf_shared AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
  add_test(NAME exports COMMAND sh ${NPF_LIB_DIR}/scripts/exports-check.sh
           $<TARGET_FILE:npf_shared> ${NPF_LIB_DIR}/src/api/npf.def)
endif()

# The Rust binding's declarations against npf.h (bindings/rust/check.sh):
# its structures' layout, and every function, structure, callback type and
# constant against bindgen's reading of the header. They need cargo with the
# crates in its local cache (no network is used), and libclang for the
# second: skipped where one is missing.
find_program(NPF_CARGO cargo HINTS $ENV{HOME}/.cargo/bin)
if(NPF_CARGO)
  foreach(_check layout abi)
    add_test(NAME rust_${_check}
             COMMAND ${CMAKE_COMMAND} -E env NPF_CARGO=${NPF_CARGO} CARGO_TARGET_DIR=${CMAKE_CURRENT_BINARY_DIR}/rust
                     sh ${NPF_LIB_DIR}/bindings/rust/check.sh ${_check})
    set_tests_properties(rust_${_check} PROPERTIES SKIP_RETURN_CODE 77)
  endforeach()
endif()
