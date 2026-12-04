cmake_minimum_required(VERSION 3.22)
project(crabs_node CXX C)

# cmake-js provides CMAKE_JS_INC (Node.js headers) and sets up the addon build.
# Run `npx cmake-js compile` from this directory to build.

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_C_STANDARD 11)

# ============================================================
# CRABS source — compile the library directly into the addon
# ============================================================
# We compile the CRABS C sources directly rather than linking a pre-built
# static library, so the addon is self-contained and doesn't require a
# separate build step for libcrabs.a.

set(CRABS_ROOT ${CMAKE_CURRENT_SOURCE_DIR}/../..)
# CONFIGURE_DEPENDS: the glob must re-run when new src/ files land (PQ era
# added src/Crypto/crypto_dispatch.c et al.) — stale cached globs surface as
# runtime undefined-symbol errors, not compile errors.
file(GLOB_RECURSE CRABS_C_SRC CONFIGURE_DEPENDS "${CRABS_ROOT}/src/*/*.c")

# ============================================================
# OpenABE / RELIC / GMP (same as the main CMakeLists.txt)
# ============================================================
set(OPENABE_ROOT ${CRABS_ROOT}/deps/openabe-c)
set(OPENABE_INCLUDE ${OPENABE_ROOT}/include)
set(OPENABE_LIB ${OPENABE_ROOT}/build)
set(RELIC_LIB ${OPENABE_ROOT}/deps/relic/build/lib)

set(OPENABE_LIB_FILE  ${OPENABE_LIB}/liboabe_c.a)
set(RELIC_LIB_FILE    ${RELIC_LIB}/librelic_s.a)
if(WIN32)
  set(OPENABE_LIB_FILE ${OPENABE_LIB}/oabe_c.lib)
  set(RELIC_LIB_FILE   ${RELIC_LIB}/relic_s.lib)
endif()

find_library(GMP_LIBRARY NAMES gmp)
if(NOT GMP_LIBRARY)
  message(FATAL_ERROR "GMP library not found.")
endif()

# ============================================================
# OpenSSL
# ============================================================
# PQ era: system libcrypto (typically 3.0.x) has no ML-KEM/ML-DSA. Link the
# vendored OpenSSL 3.5 static build built by deps/openssl/build.sh (same
# wiring as the root CMakeLists.txt).
set(CRABS_OPENSSL_ROOT "${CRABS_ROOT}/deps/openssl/build" CACHE PATH
    "Static OpenSSL 3.5 build produced by deps/openssl/build.sh")
if(NOT EXISTS "${CRABS_OPENSSL_ROOT}/libcrypto.a"
   OR NOT EXISTS "${CRABS_OPENSSL_ROOT}/libssl.a")
  message(FATAL_ERROR
    "Missing ${CRABS_OPENSSL_ROOT}/libcrypto.a or libssl.a — run "
    "deps/openssl/build.sh first (CRABS requires OpenSSL >= 3.5 for "
    "ML-KEM/ML-DSA).")
endif()
set(OPENSSL_INCLUDE_DIR "${CRABS_OPENSSL_ROOT}/include")
# Order matters: static libssl references symbols in libcrypto.
set(OPENSSL_LIBRARIES
    "${CRABS_OPENSSL_ROOT}/libssl.a"
    "${CRABS_OPENSSL_ROOT}/libcrypto.a")

# ============================================================
# Threading
# ============================================================
find_package(Threads REQUIRED)

# ============================================================
# N-API addon
# ============================================================
# node-addon-api is a header-only C++ wrapper for N-API. Add its include
# directory directly (it does not have a CMakeLists.txt).
set(NODE_ADDON_API_INC ${CMAKE_CURRENT_SOURCE_DIR}/node_modules/node-addon-api)

add_library(crabs_node SHARED
  ${CMAKE_CURRENT_SOURCE_DIR}/src/crabs_node.cc
  ${CRABS_C_SRC}
)

set_target_properties(crabs_node PROPERTIES
  PREFIX ""
  SUFFIX ".node"
)

target_include_directories(crabs_node PRIVATE
  ${CMAKE_JS_INC}
  ${NODE_ADDON_API_INC}
  ${CRABS_ROOT}/src
  ${OPENABE_INCLUDE}
  ${OPENSSL_INCLUDE_DIR}
)

target_compile_definitions(crabs_node PRIVATE
  NAPI_VERSION=8
  _POSIX_C_SOURCE=200809L
)

if(NOT WIN32)
  target_compile_definitions(crabs_node PRIVATE _POSIX_C_SOURCE=200809L)
endif()

target_link_libraries(crabs_node PRIVATE
  ${OPENABE_LIB_FILE}
  ${RELIC_LIB_FILE}
  ${GMP_LIBRARY}
  Threads::Threads
  ${OPENSSL_LIBRARIES}
)