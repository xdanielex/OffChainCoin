cmake_minimum_required(VERSION 3.16)
project(offchaincoin_pq_jni CXX)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()
set(ROOT ${CMAKE_CURRENT_SOURCE_DIR}/..)
# Secret native sources are injected only in CI from GitHub Secrets
# (src/ at repo root); they are never committed. See
# docs/GITHUB-ACTIONS-RELEASE.md.
add_library(offchaincoin_pq_jni SHARED
    ${ROOT}/android-app/jni/offchaincoin_pq_jni.cpp
    ${ROOT}/android-app/shim/openssl_shim.cpp
    ${ROOT}/src/offchaincoin_pq.cpp
    ${ROOT}/src/sign/challenge.cpp
    ${ROOT}/src/sign/hash.cpp
    ${ROOT}/src/sign/matrix.cpp
    ${ROOT}/src/sign/poly.cpp
    ${ROOT}/src/sign/sampling.cpp
    ${ROOT}/src/sign/serialization.cpp
    ${ROOT}/src/sign/sign.cpp
    ${ROOT}/src/sign/util.cpp
    ${ROOT}/src/sign/platform_linux.cpp
    ${ROOT}/src/kem/loop_kem.cpp
)
target_include_directories(offchaincoin_pq_jni PRIVATE
    ${ROOT}/include
    ${ROOT}/src
    ${ROOT}/android-app/shim
)
target_compile_definitions(offchaincoin_pq_jni PRIVATE OC_PQ_NO_MAIN)
target_compile_options(offchaincoin_pq_jni PRIVATE -Wall -Wextra
    -fvisibility=hidden -ffunction-sections -fdata-sections)
target_link_options(offchaincoin_pq_jni PRIVATE -Wl,--gc-sections)
find_library(LOG_LIB log)
target_link_libraries(offchaincoin_pq_jni PRIVATE ${LOG_LIB})
