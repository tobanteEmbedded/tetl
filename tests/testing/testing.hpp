// SPDX-License-Identifier: BSL-1.0
// SPDX-FileCopyrightText: Copyright (C) 2021 Tobias Hienzsch

#ifndef TETL_TEST_TESTING_TESTING_HPP
#define TETL_TEST_TESTING_TESTING_HPP

#include <etl/cassert.hpp>

#if defined(TETL_ENABLE_CXX_MODULES)
import etl;
#else
    #include <etl/type_traits.hpp>
#endif

namespace tetl_test {
// Pass the result as an argument so Clang does not fold the entire check as an if condition.
constexpr auto check(bool passed, etl::assert_msg const& msg) -> void
{
    if (not passed) [[unlikely]] {
        etl::assert_handler(msg);
    }
}
} // namespace tetl_test

#define CHECK(...)                                                                                                     \
    ::tetl_test::check(                                                                                                \
        static_cast<bool>((__VA_ARGS__)),                                                                              \
        etl::assert_msg{                                                                                               \
            __LINE__,                                                                                                  \
            __FILE__,                                                                                                  \
            __func__,                                                                                                  \
            #__VA_ARGS__,                                                                                              \
        }                                                                                                              \
    )

#define CHECK_FALSE(...)     CHECK(not(__VA_ARGS__))
#define CHECK_NOEXCEPT(...)  CHECK(noexcept(__VA_ARGS__))
#define CHECK_SAME_TYPE(...) CHECK(etl::is_same_v<__VA_ARGS__>)
#define STATIC_CHECK(...)                                                                                              \
    do {                                                                                                               \
        static_assert(__VA_ARGS__);                                                                                    \
        CHECK(__VA_ARGS__);                                                                                            \
    } while (false)

#endif // TETL_TEST_TESTING_TESTING_HPP
