cmake_minimum_required(VERSION 3.22.1)
project(shielddns_engine C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

add_library(
    shielddns_engine
    SHARED
    blocklist_engine.c
    dns_packet.c
    jni_bridge.c
)

target_compile_options(shielddns_engine PRIVATE -O3 -Wall -Wextra -Werror)

find_library(log-lib log)
target_link_libraries(shielddns_engine ${log-lib})
