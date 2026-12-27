find_package(GTest REQUIRED)
include(GoogleTest)

add_executable(installer-tests
    authorization_test.cpp
    disks_test.cpp
    installer_test.cpp
    keepawake_test.cpp
    keyboardlayout_test.cpp
    languages_test.cpp
    partitioning_test.cpp
    plan_test.cpp
    timezones_test.cpp
    window_test.cpp
    installgate_test.cpp
)
target_link_libraries(installer-tests PRIVATE installer-service installer-ui GTest::gtest_main)
# The shipped polkit files are read as they are, from the source tree.
target_compile_definitions(installer-tests PRIVATE MORI_INSTALLER_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/..")
gtest_discover_tests(installer-tests)

add_executable(installer-capture capture.cpp)
target_link_libraries(installer-capture PRIVATE installer-ui installer-service)
