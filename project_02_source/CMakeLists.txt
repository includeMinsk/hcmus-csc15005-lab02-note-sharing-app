cmake_minimum_required(VERSION 3.21)

project(Lab02NoteSharing VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(MSVC)
  add_compile_options(/W4 /utf-8)
else()
  add_compile_options(-Wall -Wextra -Wpedantic)
endif()

# Thu vien (cai tu dong qua vcpkg manifest mode, xem vcpkg.json)
find_package(OpenSSL REQUIRED)
find_package(unofficial-sqlite3 CONFIG REQUIRED)
find_package(httplib CONFIG REQUIRED)
find_package(jwt-cpp CONFIG REQUIRED)
find_package(CLI11 CONFIG REQUIRED)
find_package(nlohmann_json CONFIG REQUIRED)
find_package(GTest CONFIG REQUIRED)

add_subdirectory(crypto)
add_subdirectory(server)
add_subdirectory(client)

enable_testing()
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../project_02_test/CMakeLists.txt")
  add_subdirectory(${CMAKE_CURRENT_SOURCE_DIR}/../project_02_test ${CMAKE_CURRENT_BINARY_DIR}/test)
else()
  message(WARNING "Khong thay ../project_02_test: bo qua phan kiem thu.")
endif()
