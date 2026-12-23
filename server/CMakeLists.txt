add_library(server_core STATIC
  db.cpp
  e2e_api.cpp
  notes_api.cpp
  validation.cpp
)

target_include_directories(server_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})

target_link_libraries(server_core PUBLIC
  crypto
  httplib::httplib
  unofficial::sqlite3::sqlite3
  nlohmann_json::nlohmann_json)

add_executable(server main.cpp)

target_link_libraries(server PRIVATE
  server_core
  httplib::httplib
  jwt-cpp::jwt-cpp)

if(WIN32)
  target_compile_definitions(server PRIVATE _WIN32_WINNT=0x0A00)
endif()