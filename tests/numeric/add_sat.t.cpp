// SPDX-License-Identifier: BSL-1.0
// SPDX-FileCopyrightText: Copyright (C) 2024 Tobias Hienzsch

#include "testing/testing.hpp"

#if defined(TETL_ENABLE_CXX_MODULES)
import etl;
#else
    #include <etl/array.hpp>
    #include <etl/limits.hpp>
    #include <etl/numeric.hpp>
#endif

template <typename T>
static constexpr auto test(auto add) -> bool
{
    using limits = etl::numeric_limits<T>;

    CHECK(add(T(0), T(0)) == T(0));
    CHECK(add(T(1), T(0)) == T(1));
    CHECK(add(T(1), T(1)) == T(2));

    CHECK(add(limits::max(), T(0)) == limits::max());
    CHECK(add(limits::max(), T(1)) == limits::max());
    CHECK(add(limits::max(), T(2)) == limits::max());

    if constexpr (etl::is_signed_v<T>) {
        CHECK(add(limits::min(), T(-0)) == limits::min());
        CHECK(add(limits::min(), T(-1)) == limits::min());
        CHECK(add(limits::min(), T(-2)) == limits::min());
    }

    return true;
}

static constexpr auto test_all() -> bool
{
    auto const add      = [](auto x, auto y) { return etl::add_sat(x, y); };
    auto const fallback = [](auto x, auto y) { return etl::detail::add_sat_fallback(x, y); };

    CHECK(test<unsigned char>(add));
    CHECK(test<unsigned short>(add));
    CHECK(test<unsigned int>(add));
    CHECK(test<unsigned long>(add));
    CHECK(test<unsigned long long>(add));

    CHECK(test<signed char>(add));
    CHECK(test<signed short>(add));
    CHECK(test<signed int>(add));
    CHECK(test<signed long>(add));
    CHECK(test<signed long long>(add));

    CHECK(test<unsigned char>(fallback));
    CHECK(test<unsigned short>(fallback));
    CHECK(test<unsigned int>(fallback));
    CHECK(test<unsigned long>(fallback));
    CHECK(test<unsigned long long>(fallback));

    CHECK(test<signed char>(fallback));
    CHECK(test<signed short>(fallback));
    CHECK(test<signed int>(fallback));
    CHECK(test<signed long>(fallback));
    CHECK(test<signed long long>(fallback));

    return true;
}

auto main() -> int
{
    STATIC_CHECK(test_all());
    return 0;
}
