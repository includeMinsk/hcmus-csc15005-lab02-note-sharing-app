add_executable(server main.cpp)
target_link_libraries(server PRIVATE
  crypto
  unofficial::sqlite3::sqlite3
  httplib::httplib
  jwt-cpp::jwt-cpp
  nlohmann_json::nlohmann_json)

if(WIN32)
  target_compile_definitions(server PRIVATE _WIN32_WINNT=0x0A00)
endif()
