add_executable(interop interop.c)
target_link_libraries(interop PRIVATE woqs)
add_test(NAME interop COMMAND interop)

find_program(OPENSSL openssl REQUIRED)
add_executable(handshake handshake.c)
target_link_libraries(handshake PRIVATE woqs)
add_test(NAME tls13 COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/tls.sh"
         "${OPENSSL}" "$<TARGET_FILE:handshake>")
set_tests_properties(interop tls13 PROPERTIES TIMEOUT 20)
