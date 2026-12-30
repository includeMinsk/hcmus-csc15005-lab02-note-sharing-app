# client_core: toan bo logic (HTTP, phien, dang ky/dang nhap), de kiem thu duoc ma khong can chay CLI.
add_library(client_core STATIC
  api_client.cpp
  session_store.cpp
  jwt_util.cpp
  prompt.cpp
  auth_flow.cpp
  notes_client.cpp
  e2e_client.cpp
)
target_include_directories(client_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(client_core PUBLIC
  crypto
  httplib::httplib
  nlohmann_json::nlohmann_json)

add_executable(client main.cpp auth_commands.cpp note_commands.cpp e2e_commands.cpp)
target_link_libraries(client PRIVATE client_core CLI11::CLI11)

if(WIN32)
  target_compile_definitions(client_core PUBLIC _WIN32_WINNT=0x0A00)
endif()