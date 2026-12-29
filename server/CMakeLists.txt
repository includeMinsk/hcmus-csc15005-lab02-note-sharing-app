add_library(server_core STATIC
  db.cpp
  validation.cpp
  auth.cpp
  e2e_api.cpp
  notes_api.cpp
  cleanup.cpp
)

target_include_directories(server_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})

target_link_libraries(server_core
  PUBLIC
    crypto
    unofficial::sqlite3::sqlite3
    nlohmann_json::nlohmann_json
    httplib::httplib
  PRIVATE
    jwt-cpp::jwt-cpp
)

# auth.cpp dung traits nlohmann-json nen khong can picojson.
target_compile_definitions(server_core PRIVATE JWT_DISABLE_PICOJSON)

if(WIN32)
  target_compile_definitions(server_core PUBLIC _WIN32_WINNT=0x0A00)
endif()

add_executable(server main.cpp)

target_link_libraries(server PRIVATE server_core)