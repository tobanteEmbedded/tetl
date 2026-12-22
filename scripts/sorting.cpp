// SPDX-License-Identifier: BSL-1.0
// SPDX-FileCopyrightText: Copyright (C) 2025 Tobias Hienzsch

// Count compare, copy, move & swap operations in sort algorithms.
// Run from root of git repo:
// clang++ -std=c++23 -O3 -march=native -I include scripts/sorting.cpp -o sorting
// ./sorting

#include <etl/algorithm.hpp>
#include <etl/functional.hpp>
#include <etl/iterator.hpp>
#include <etl/numeric.hpp>
#include <etl/span.hpp>

#include <algorithm>
#include <cstdint>
#include <print>
#include <random>
#include <string_view>
#include <vector>

namespace {
struct SortCounters {
    inline static uint64_t compare = 0;
    inline static uint64_t swap    = 0; // times your swap(T&,T&) was used
    inline static uint64_t copy    = 0; // copy-ctor or copy-assign
    inline static uint64_t move    = 0; // move-ctor or move-assign

    static void reset()
    {
        compare = swap = copy = move = 0;
    }
};

template <typename T>
struct Instrumented {
    T v;

    Instrumented() = default;
    Instrumented(T const& x)
        : v(x)
    {
    }
    Instrumented(T&& x) noexcept(etl::is_nothrow_move_constructible_v<T>)
        : v(etl::move(x))
    {
    }

    Instrumented(Instrumented const& o)
        : v(o.v)
    {
        ++SortCounters::copy;
    }
    Instrumented(Instrumented&& o) noexcept(etl::is_nothrow_move_constructible_v<T>)
        : v(etl::move(o.v))
    {
        ++SortCounters::move;
    }

    auto operator=(Instrumented const& o) -> Instrumented&
    {
        v = o.v;
        ++SortCounters::copy;
        return *this;
    }
    auto operator=(Instrumented&& o) noexcept(etl::is_nothrow_move_assignable_v<T>) -> Instrumented&
    {
        v = etl::move(o.v);
        ++SortCounters::move;
        return *this;
    }

    friend auto operator<(Instrumented const& lhs, Instrumented const& rhs) -> bool
    {
        ++SortCounters::compare;
        return lhs.v < rhs.v;
    }

    friend auto swap(Instrumented& lhs, Instrumented& rhs) noexcept(noexcept(etl::swap(lhs.v, rhs.v))) -> void
    {
        using etl::swap;
        swap(lhs.v, rhs.v);
        ++SortCounters::swap;
    }
};

// handy lower bound log2(n!) to compare with comparison sorts’ theoretical minimum
auto log2_factorial(size_t n) -> double
{
    double s = 0.0;
    for (size_t i = 2; i <= n; ++i) {
        s += std::log2(static_cast<double>(i));
    }
    return s;
}

struct Result {
    std::string_view label;
    std::size_t compares;
    std::size_t swap;
    std::size_t copy;
    std::size_t move;
};

template <typename SortFn>
auto run_case(auto seed, char const* label, SortFn sorter, size_t n) -> Result
{
    auto rng = std::mt19937(seed);
    auto a   = std::vector<Instrumented<int>>{};
    a.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        a.emplace_back(static_cast<int>(rng()));
    }

    SortCounters::reset();
    auto aview = etl::span<Instrumented<int>>{a.data(), a.size()};
    sorter(aview.begin(), aview.end()); // call your sorter or std::sort

    return {
        .label    = label,
        .compares = SortCounters::compare,
        .swap     = SortCounters::swap,
        .copy     = SortCounters::copy,
        .move     = SortCounters::move,
    };
}

} // namespace

auto main() -> int
{
    for (auto const n : {1zu << 2zu, 1zu << 4zu, 1zu << 8zu, 1zu << 12zu, 1zu << 14zu}) {
        auto const seed = std::random_device{}();

        auto results = std::vector<Result>{};
        results.push_back(run_case(seed, "std::sort", [](auto f, auto l) { std::sort(f, l); }, n));
        results.push_back(run_case(seed, "etl::sort", [](auto f, auto l) { etl::sort(f, l); }, n));

        results.push_back(run_case(seed, "std::stable_sort", [](auto f, auto l) { std::stable_sort(f, l); }, n));
        results.push_back(run_case(seed, "etl::stable_sort", [](auto f, auto l) { etl::stable_sort(f, l); }, n));

        results.push_back(run_case(seed, "etl::merge_sort", [](auto f, auto l) { etl::merge_sort(f, l); }, n));
        results.push_back(run_case(seed, "etl::quick_sort", [](auto f, auto l) { etl::quick_sort(f, l); }, n));
        results.push_back(run_case(seed, "etl::insertion_sort", [](auto f, auto l) { etl::insertion_sort(f, l); }, n));
        results.push_back(run_case(seed, "etl::bubble_sort", [](auto f, auto l) { etl::bubble_sort(f, l); }, n));
        results.push_back(run_case(seed, "etl::exchange_sort", [](auto f, auto l) { etl::exchange_sort(f, l); }, n));
        results.push_back(run_case(seed, "etl::gnome_sort", [](auto f, auto l) { etl::gnome_sort(f, l); }, n));

        // run_case(seed, "std::nth_element", [](auto f, auto l) { std::nth_element(f, etl::midpoint(f, l), l); }, n);
        // run_case(seed, "etl::nth_element", [](auto f, auto l) { etl::nth_element(f, etl::midpoint(f, l), l); }, n);

        std::ranges::sort(results, std::less(), &Result::compares);
        std::println(
            "{:^20}|{:^10}|{:^15}|{:^15}|{:^15}|{:^15}|{:^10}|{:^10}|{:^10}",
            "Algorithm",
            "Size",
            "Comps",
            "Comps/(n^2)",
            "Comps/(nlogn)",
            "Comps/(n!)",
            "Swap",
            "Copy",
            "Move"
        );

        for (auto const& result : results) {
            double const lb    = log2_factorial(n);                     // ~ n log2 n - 1.44 n
            double const nlogn = static_cast<double>(n) * std::log2(n); // rough model

            std::println(
                "{:20}|{:^10}|{:^15}|{:^15.3f}|{:^15.3f}|{:^15.3f}|{:^10}|{:^10}|{:^10}",
                result.label,
                n,
                result.compares,
                static_cast<double>(result.compares) / static_cast<double>(n * n),
                static_cast<double>(result.compares) / std::max(1.0, nlogn),
                static_cast<double>(result.compares) / std::max(1.0, lb),
                result.swap,
                result.copy,
                result.move
            );
        }

        std::println("");
    }
}
