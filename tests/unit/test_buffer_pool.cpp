#include "evbulut/core/buffer_pool.hpp"

#include <gtest/gtest.h>

#include <thread>
#include <vector>

using namespace evbulut;

TEST(SlabBufferPool, EnforcesCapacityAndReleasesViaRaii) {
    SlabBufferPool pool(1024, 4);
    EXPECT_EQ(pool.availableBlocks(), 4U);

    {
        std::vector<BufferLease> leases;
        for (int i = 0; i < 4; ++i) {
            auto lease = pool.acquire();
            ASSERT_TRUE(lease);
            EXPECT_EQ(lease.value().capacity(), 1024U);
            leases.push_back(std::move(lease.value()));
        }
        EXPECT_EQ(pool.availableBlocks(), 0U);
        EXPECT_EQ(pool.acquire().error().code, ErrorCode::PoolExhausted);
    }

    EXPECT_EQ(pool.availableBlocks(), 4U);
}

TEST(SlabBufferPool, ConcurrentAcquireReleaseIsSafe) {
    SlabBufferPool pool(256, 32);
    std::vector<std::thread> threads;
    for (int t = 0; t < 8; ++t) {
        threads.emplace_back([&pool]() {
            for (int i = 0; i < 500; ++i) {
                auto lease = pool.acquire();
                if (lease) {
                    lease.value().data()[0] = static_cast<std::uint8_t>(i & 0xFF);
                    lease.value().setSize(1);
                }
            }
        });
    }
    for (auto& th : threads) th.join();
    EXPECT_EQ(pool.availableBlocks(), 32U);
}
