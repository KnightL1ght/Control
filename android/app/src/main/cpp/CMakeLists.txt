cmake_minimum_required(VERSION 3.22.1)
project(control_jni C)

add_library(dl_android_ffi STATIC IMPORTED)
set_target_properties(dl_android_ffi PROPERTIES
    IMPORTED_LOCATION "${CMAKE_SOURCE_DIR}/../jniStaticLibs/${ANDROID_ABI}/libdl_android_ffi.a"
)

add_library(control_jni SHARED jni_bridge.c)
target_include_directories(control_jni PRIVATE "${CMAKE_SOURCE_DIR}")
target_link_libraries(control_jni PRIVATE dl_android_ffi log m dl)
target_link_options(control_jni PRIVATE -Wl,-z,max-page-size=16384 -Wl,--gc-sections)
