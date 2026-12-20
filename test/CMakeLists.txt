add_executable(lab02_tests test_toolchain.cpp)
target_link_libraries(lab02_tests PRIVATE
  crypto
  GTest::gtest
  GTest::gtest_main)

include(GoogleTest)
gtest_discover_tests(lab02_tests)
