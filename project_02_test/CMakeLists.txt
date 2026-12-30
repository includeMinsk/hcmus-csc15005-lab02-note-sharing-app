add_executable(lab02_tests
  test_toolchain.cpp
  crypto/test_primitives.cpp
  crypto/test_chunked.cpp
  crypto/test_keywrap.cpp
  crypto/test_e2e.cpp
  crypto/test_account.cpp
  server/test_A1.cpp
  server/test_A2.cpp
  server/test_auth_http.cpp
  server/test_C1_API.cpp
  server/test_D2.cpp
  server/test_C3b.cpp
  client/test_A3_session.cpp
  client/test_A3_flow.cpp
  client/test_C1_CLI.cpp
  client/test_B3_flow.cpp
  client/test_D2_CLI.cpp
)
target_link_libraries(lab02_tests PRIVATE
  crypto
  server_core
  client_core
  httplib::httplib
  GTest::gtest
  GTest::gtest_main)

include(GoogleTest)
gtest_discover_tests(lab02_tests)

add_subdirectory(e2e)
