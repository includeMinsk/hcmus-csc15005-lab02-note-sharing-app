# T: kiem thu dau-cuoi. Chay server va client that (tep thuc thi), khong goi ham noi bo.
add_executable(lab02_e2e_tests process.cpp test_e2e_app.cpp)
add_dependencies(lab02_e2e_tests server client)
target_compile_definitions(lab02_e2e_tests PRIVATE
  E2E_SERVER_EXE="$<TARGET_FILE:server>"
  E2E_CLIENT_EXE="$<TARGET_FILE:client>"
  E2E_FIXTURES_DIR="${CMAKE_CURRENT_SOURCE_DIR}/fixtures")
target_link_libraries(lab02_e2e_tests PRIVATE
  crypto
  server_core
  GTest::gtest
  GTest::gtest_main)

gtest_discover_tests(lab02_e2e_tests PROPERTIES LABELS e2e TIMEOUT 300)
