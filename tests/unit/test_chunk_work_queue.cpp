#include "evbulut/transport/chunk_work_queue.hpp"

#include <gtest/gtest.h>

#include <atomic>
#include <thread>
#include <vector>

using namespace evbulut;

TEST(ChunkWorkQueue, ConcurrentConsumersProcessEveryChunkOnce) {
    constexpr std::size_t kTotal = 2000;
    std::vector<std::uint64_t> ids(kTotal);
    for (std::size_t i = 0; i < kTotal; ++i) ids[i] = i;

    ChunkWorkQueue q;
    q.reset(ids);
    EXPECT_EQ(q.remaining(), kTotal);

    std::atomic<std::size_t> seen{0};
    std::vector<std::atomic<int>> hits(kTotal);
    for (auto& h : hits) h.store(0);

    std::vector<std::thread> workers;
    for (int w = 0; w < 8; ++w) {
        workers.emplace_back([&]() {
            while (auto idx = q.pop()) {
                hits[static_cast<std::size_t>(*idx)].fetch_add(1);
                seen.fetch_add(1);
            }
        });
    }
    for (auto& th : workers) th.join();

    EXPECT_TRUE(q.empty());
    EXPECT_EQ(seen.load(), kTotal);
    for (const auto& h : hits) {
        EXPECT_EQ(h.load(), 1);
    }
}

TEST(ChunkWorkQueue, RequeueFrontPlacesItemFirst) {
    const std::vector<std::uint64_t> ids = {1, 2, 3};
    ChunkWorkQueue q;
    q.reset(ids);
    EXPECT_EQ(q.pop(), 1U);
    q.requeueFront(1U);
    EXPECT_EQ(q.pop(), 1U);
    EXPECT_EQ(q.pop(), 2U);
    EXPECT_EQ(q.pop(), 3U);
    EXPECT_FALSE(q.pop().has_value());
}
