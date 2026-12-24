cmake_minimum_required(VERSION 3.10)
project(runtime_guard C)

add_library(runtime_guard SHARED memory_reader.c loader_view.c)
# 16 KB pages: Google Play requires this for apps that target Android 15 and later.
# NDK r27 and lower need both flags.
target_link_options(runtime_guard PRIVATE "-Wl,-z,max-page-size=16384" "-Wl,-z,common-page-size=16384")
