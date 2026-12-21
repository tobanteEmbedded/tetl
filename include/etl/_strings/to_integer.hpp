// SPDX-License-Identifier: BSL-1.0
// SPDX-FileCopyrightText: Copyright (C) 2024 Tobias Hienzsch

#ifndef TETL_STRINGS_TO_INTEGER_HPP
#define TETL_STRINGS_TO_INTEGER_HPP

#include <etl/_cctype/isalpha.hpp>
#include <etl/_cctype/isdigit.hpp>
#include <etl/_cctype/isspace.hpp>
#include <etl/_cctype/tolower.hpp>
#include <etl/_concepts/integral.hpp>
#include <etl/_concepts/signed_integral.hpp>
#include <etl/_cstddef/size_t.hpp>
#include <etl/_iterator/next.hpp>
#include <etl/_limits/numeric_limits.hpp>
#include <etl/_numeric/abs.hpp>
#include <etl/_string_view/basic_string_view.hpp>
#include <etl/_type_traits/conditional.hpp>

namespace etl::strings {

struct to_integer_options {
    bool skip_leading_whitespace           = true;
    bool check_overflow                    = true;
    bool match_rest_of_pattern_on_overflow = true;
};

enum struct to_integer_error : unsigned char {
    none,
    invalid_input,
    overflow,
};

template <integral Int>
struct to_integer_result {
    char const* end{nullptr};
    to_integer_error error{to_integer_error::none};
    Int value{};
};

template <integral Int, to_integer_options Options>
struct to_integer_t {
    [[nodiscard]] constexpr auto operator()(string_view str, Int base = Int{10}) const -> to_integer_result<Int>
    {
        auto const length        = str.size();
        auto const wouldOverflow = overflow_checker<Options.check_overflow>{base};

        // empty or only whitespace
        auto pos = parse_whitespace(str);
        if (pos == length) {
            return invalid_input_error(str.data());
        }

        // optional minus for signed types
        [[maybe_unused]] auto positive = true;
        if constexpr (signed_integral<Int>) {
            if (str[pos] == '-') {
                positive = false;
                if (++pos == length) {
                    // minus "-" was last character in string
                    return invalid_input_error(str.data());
                }
            }
        }

        // first digit
        auto value = [&] {
            auto const digit = parse_digit(static_cast<int>(str[pos++]));
            if constexpr (signed_integral<Int>) {
                return static_cast<Int>(-digit);
            } else {
                return digit;
            }
        }();

        if (etl::abs(value) >= base) {
            return invalid_input_error(str.data());
        }

        // loop over rest of digits
        for (; pos != length; ++pos) {
            auto const digit = parse_digit(static_cast<int>(str[pos]));
            if (digit >= base) {
                break;
            }

            if (wouldOverflow(value, digit)) {
                return overflow_error<true>(str, pos, base);
            }

            if constexpr (signed_integral<Int>) {
                value = static_cast<Int>(value * base - digit);
            } else {
                value = static_cast<Int>(value * base + digit);
            }
        }

        if constexpr (signed_integral<Int>) {
            if (positive) {
                if (value == numeric_limits<Int>::min()) {
                    return overflow_error<false>(str, pos, base);
                }
                value *= Int{-1};
            }
        }

        auto const end = etl::next(str.data(), static_cast<etl::ptrdiff_t>(pos));
        return {
            .end   = end,
            .error = to_integer_error::none,
            .value = value,
        };
    }

private:
    [[nodiscard]] static constexpr auto parse_whitespace(string_view str) -> size_t
    {
        auto pos          = 0zu;
        auto const length = str.size();
        if constexpr (Options.skip_leading_whitespace) {
            while (pos != length and static_cast<bool>(etl::isspace(static_cast<int>(str[pos])))) {
                ++pos;
            }
        }
        return pos;
    }

    [[nodiscard]] static constexpr auto parse_digit(int ch) -> Int
    {
        if (etl::isdigit(ch) != 0) {
            return static_cast<Int>(ch - int{'0'});
        }
        if (etl::isalpha(ch) != 0) {
            return static_cast<Int>(static_cast<Int>(etl::tolower(ch)) - Int{'a'} + Int{10});
        }
        return etl::numeric_limits<Int>::max(); // always greater than base
    }

    [[nodiscard]] static constexpr auto invalid_input_error(char const* end)
    {
        return to_integer_result<Int>{
            .end   = end,
            .error = to_integer_error::invalid_input,
        };
    }

    template <bool MatchRestOfPattern>
    [[nodiscard]] static constexpr auto overflow_error(string_view str, auto pos, Int base)
    {
        if constexpr (MatchRestOfPattern and Options.match_rest_of_pattern_on_overflow) {
            for (; pos != str.size(); ++pos) {
                auto const digit = parse_digit(static_cast<int>(str[pos]));
                if (digit >= base) {
                    break;
                }
            }
        }
        return to_integer_result<Int>{
            .end   = etl::next(str.data(), static_cast<etl::ptrdiff_t>(pos)),
            .error = to_integer_error::overflow,
        };
    }

    struct nop_overflow_checker {
        explicit constexpr nop_overflow_checker(Int /*base*/) noexcept { }

        [[nodiscard]] constexpr auto operator()(Int /*value*/, Int /*digit*/) const noexcept -> bool
        {
            return false;
        }
    };

    struct unsigned_overflow_checker {
        explicit constexpr unsigned_overflow_checker(Int base) noexcept
            : _maxDivBase{static_cast<Int>(numeric_limits<Int>::max() / base)}
            , _maxModBase{static_cast<Int>(numeric_limits<Int>::max() % base)}
        {
        }

        [[nodiscard]] constexpr auto operator()(Int value, Int digit) const noexcept -> bool
        {
            return value > _maxDivBase or (value == _maxDivBase and digit > _maxModBase);
        }

    private:
        Int _maxDivBase;
        Int _maxModBase;
    };

    struct signed_overflow_checker {
        explicit constexpr signed_overflow_checker(Int base) noexcept
            : _minDivBase{static_cast<Int>(numeric_limits<Int>::min() / base)}
            , _minModBase{abs(static_cast<Int>(numeric_limits<Int>::min() % base))}
        {
        }

        [[nodiscard]] constexpr auto operator()(Int value, Int digit) const noexcept -> bool
        {
            return value < _minDivBase or (value == _minDivBase and digit > _minModBase);
        }

    private:
        Int _minDivBase;
        Int _minModBase;
    };

    template <bool Check>
    using overflow_checker = conditional_t<
        Check,
        conditional_t<signed_integral<Int>, signed_overflow_checker, unsigned_overflow_checker>,
        nop_overflow_checker
    >;
};

template <integral Int, to_integer_options Options = to_integer_options{}>
inline constexpr auto to_integer = to_integer_t<Int, Options>{};

} // namespace etl::strings

#endif // TETL_STRINGS_TO_INTEGER_HPP
