/**
 * Copyright Soramitsu Co., Ltd. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

#include <libp2p/network/route_helper.hpp>

#include <gtest/gtest.h>
#include "testutil/prepare_loggers.hpp"

using libp2p::network::RouteHelper;

class RouteHelperTest : public ::testing::Test {
 protected:
  void SetUp() override {
    testutil::prepareLoggers();
  }
};

TEST_F(RouteHelperTest, IPv4Loopback) {
  auto route = RouteHelper::getPreferredRoute("127.0.0.1");
  ASSERT_TRUE(route) << route.error().message();
  EXPECT_EQ(route.value().source_address, "127.0.0.1");
}

TEST_F(RouteHelperTest, IPv6Loopback) {
  auto route = RouteHelper::getPreferredRoute("::1");
  ASSERT_TRUE(route) << route.error().message();
  EXPECT_EQ(route.value().source_address, "::1");
}

TEST_F(RouteHelperTest, InvalidDestination) {
  EXPECT_FALSE(RouteHelper::getPreferredRoute("not-an-ip"));
}
