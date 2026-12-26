add_library(mldsa_core STATIC
  crypto/mldsa_wrap.c
  crypto/mlkem_wrap.c
  crypto/kex.c
  crypto/aead.c
  protocol/handshake.c
  protocol/session.c
  protocol/transcript.c
  protocol/keystore.c
  util/secure_mem.c
  util/secure_mem_info.c
  util/mldsa_version.c
  util/wire_int.c
)

target_include_directories(mldsa_core PUBLIC
  ${PROJECT_SOURCE_DIR}/include
  ${CMAKE_CURRENT_SOURCE_DIR}/crypto
  ${CMAKE_CURRENT_SOURCE_DIR}/protocol
  ${CMAKE_CURRENT_SOURCE_DIR}/util
)

target_link_libraries(mldsa_core PUBLIC ${MLDSA_OQS_TARGET} sodium)

# V4-379: the name a program of your own links -- target_link_libraries(app
# PRIVATE mldsa::core) -- whether this tree was added with add_subdirectory()
# or fetched. An ALIAS, so a misspelling is a configure error and not a
# linker flag.
add_library(mldsa::core ALIAS mldsa_core)

target_compile_options(mldsa_core PRIVATE ${MLDSA_HARDENING_FLAGS} ${MLDSA_SANITIZE_FLAGS})
target_compile_definitions(mldsa_core PRIVATE ${MLDSA_HARDENING_DEFS} MLDSA_INTERNAL_BARE_SIGN)
if(MLDSA_EXPORT_HARDENING_LINK_FLAGS)
  target_link_options(mldsa_core PUBLIC ${MLDSA_SANITIZE_FLAGS} ${MLDSA_HARDENING_LINK_FLAGS})
else()
  target_link_options(mldsa_core PUBLIC ${MLDSA_SANITIZE_FLAGS})
endif()
