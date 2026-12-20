add_executable(client main.cpp)
target_link_libraries(client PRIVATE
  crypto
  CLI11::CLI11
  httplib::httplib
  nlohmann_json::nlohmann_json)

if(WIN32)
  target_compile_definitions(client PRIVATE _WIN32_WINNT=0x0A00)
endif()
