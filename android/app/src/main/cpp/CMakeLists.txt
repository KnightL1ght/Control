cmake_minimum_required(VERSION 3.22.1)
project(control_jni C)

add_library(dl_android_ffi SHARED IMPORTED)
set_target_properties(dl_android_ffi PROPERTIES
    IMPORTED_LOCATION "${CMAKE_SOURCE_DIR}/../jniLibs/${ANDROID_ABI}/libdl_android_ffi.so"
)

add_library(control_jni SHARED jni_bridge.c)
target_include_directories(control_jni PRIVATE "${CMAKE_SOURCE_DIR}")
target_link_libraries(control_jni dl_android_ffi)
