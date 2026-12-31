#include "tauriel/monitoring/network/network_monitor.hpp"

#include <gtest/gtest.h>

#include <filesystem>
#include <string>
#include <system_error>

#include "test_helpers.hpp"

namespace {

using tauriel::NetworkMonitor;
using tauriel_test::MakeTempRoot;
using tauriel_test::WriteTextFile;

int g_iw_probe_calls = 0;

std::string FakeIwConnected(const std::string&) {
  ++g_iw_probe_calls;
  return "Connected to 0a:85:6c:3a:6f:6b (on wlan0)\n"
         "\tSSID: Test Network\n"
         "\trx bitrate: 117.0 MBit/s VHT-MCS 6 VHT-NSS 2\n"
         "\ttx bitrate: 26.0 MBit/s VHT-MCS 1 VHT-NSS 2\n";
}

std::string FakeIwDisconnected(const std::string&) {
  ++g_iw_probe_calls;
  return "Not connected.\n";
}

std::string FakeIwMalformed(const std::string&) {
  ++g_iw_probe_calls;
  return "garbage\n\trx bitrate: nope MBit/s\n";
}

struct NetSysfsFixture {
  std::string root = MakeTempRoot();

  NetSysfsFixture() {
    if (!root.empty()) {
      std::filesystem::create_directories(root);
    }
  }

  ~NetSysfsFixture() {
    if (!root.empty()) {
      std::error_code ec;
      std::filesystem::remove_all(root, ec);
    }
  }

  NetSysfsFixture(const NetSysfsFixture&) = delete;
  NetSysfsFixture& operator=(const NetSysfsFixture&) = delete;

  [[nodiscard]] std::string Path(const std::string& relative) const {
    return root + "/" + relative;
  }

  void AddInterface(const std::string& iface, bool wireless = false) const {
    std::filesystem::create_directories(Path(iface));
    if (wireless) {
      std::filesystem::create_directories(Path(iface + "/wireless"));
    }
  }
};

TEST(ParseNetTypeLabel, Mapping) {
  EXPECT_EQ(NetworkMonitor::ParseNetTypeLabel("1", false), "Ethernet");
  EXPECT_EQ(NetworkMonitor::ParseNetTypeLabel("772", false), "Loopback");
  EXPECT_EQ(NetworkMonitor::ParseNetTypeLabel("1", true), "Wi-Fi");
  EXPECT_EQ(NetworkMonitor::ParseNetTypeLabel("801", false), "801");
  EXPECT_EQ(NetworkMonitor::ParseNetTypeLabel("", false), "");
  EXPECT_EQ(NetworkMonitor::ParseNetTypeLabel("", true), "Wi-Fi");
}

TEST(ParseProcNetDev, ParsesValidLinesAndSkipsMalformed) {
  const std::string kContent =
      "Inter-|   Receive                                                |  "
      "Transmit\n"
      " face |bytes    packets errs drop fifo frame compressed multicast|bytes "
      "   packets errs drop fifo colls carrier compressed\n"
      "    lo: 100 1 0 0 0 0 0 0 200 2 0 0 0 0 0 0\n"
      "  eth0: 1000 10 0 0 0 0 0 0 2000 20 0 0 0 0 0 0\n"
      "  short: 1 2 3\n"
      "  bad: abc 1 0 0 0 0 0 0 2000 20 0 0 0 0 0 0\n";
  const std::vector<tauriel::NetCounters> kRows =
      NetworkMonitor::ParseProcNetDev(kContent);
  ASSERT_EQ(kRows.size(), 2U);
  EXPECT_EQ(kRows[0].interface, "lo");
  EXPECT_EQ(kRows[0].rx_bytes, 100U);
  EXPECT_EQ(kRows[0].tx_bytes, 200U);
  EXPECT_EQ(kRows[1].interface, "eth0");
  EXPECT_EQ(kRows[1].rx_bytes, 1000U);
  EXPECT_EQ(kRows[1].tx_bytes, 2000U);
  EXPECT_TRUE(NetworkMonitor::ParseProcNetDev("").empty());
}

TEST(ParseProcNetRoute, DefaultRouteAndUnavailableStates) {
  const std::string kHeader =
      "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t"
      "MTU\tWindow\tIRTT\n";
  EXPECT_FALSE(NetworkMonitor::ParseProcNetRoute("").available);

  const tauriel::NetConnectionStatus kConnected =
      NetworkMonitor::ParseProcNetRoute(
          kHeader +
          "wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n");
  EXPECT_TRUE(kConnected.available);
  EXPECT_TRUE(kConnected.connected);
  EXPECT_EQ(kConnected.interface, "wlan0");
  EXPECT_EQ(kConnected.gateway, "192.168.1.1");

  const tauriel::NetConnectionStatus kNoDefault =
      NetworkMonitor::ParseProcNetRoute(
          kHeader +
          "wlan0\t0001A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0\n");
  EXPECT_TRUE(kNoDefault.available);
  EXPECT_FALSE(kNoDefault.connected);
  EXPECT_TRUE(kNoDefault.interface.empty());
  EXPECT_TRUE(kNoDefault.gateway.empty());

  const tauriel::NetConnectionStatus kZeroGateway =
      NetworkMonitor::ParseProcNetRoute(
          kHeader +
          "eth0\t00000000\t00000000\t0001\t0\t0\t0\t00000000\t0\t0\t0\n");
  EXPECT_TRUE(kZeroGateway.available);
  EXPECT_TRUE(kZeroGateway.connected);
  EXPECT_EQ(kZeroGateway.interface, "eth0");
  EXPECT_TRUE(kZeroGateway.gateway.empty());
}

TEST(NetworkInterfaces, FixtureSamplingDeltasAndVanishedFallback) {
  const std::string kRoot = MakeTempRoot();
  ASSERT_FALSE(kRoot.empty());
  const std::string kNetDev = kRoot + "/net_dev";
  const std::string kHeader =
      "Inter-|   Receive                                                |  "
      "Transmit\n"
      " face |bytes    packets errs drop fifo frame compressed multicast|bytes "
      "   packets errs drop fifo colls carrier compressed\n";
  auto line = [](const std::string& name, std::uint64_t rx, std::uint64_t tx) {
    return "  " + name + ": " + std::to_string(rx) + " 1 0 0 0 0 0 0 " +
           std::to_string(tx) + " 1 0 0 0 0 0 0\n";
  };
  WriteTextFile(kNetDev,
                kHeader + line("eth0", 1000, 2000) + line("eth1", 5000, 6000));

  tauriel::NetworkMonitor info;
  info.SetNetworkInterface("eth1");
  const std::vector<tauriel::NetInterfaceInfo> kFirst =
      info.GetNetworkInterfaces(kNetDev);
  ASSERT_EQ(kFirst.size(), 2U);
  EXPECT_EQ(kFirst[0].interface, "eth0");
  EXPECT_EQ(kFirst[0].rx_bytes, 1000U);
  EXPECT_EQ(kFirst[0].tx_bytes, 2000U);
  EXPECT_EQ(kFirst[0].rx_mb_s, 0.0);
  EXPECT_EQ(kFirst[0].tx_mb_s, 0.0);
  EXPECT_EQ(kFirst[1].interface, "eth1");
  EXPECT_EQ(kFirst[1].rx_bytes, 5000U);
  EXPECT_EQ(kFirst[1].tx_bytes, 6000U);
  EXPECT_EQ(info.SelectedNetworkInterface(), "eth1");

  usleep(60000);
  WriteTextFile(kNetDev, kHeader +
                             line("eth0", 1000 + 1048576, 2000 + 2 * 1048576) +
                             line("eth1", 5000, 6000));
  const std::vector<tauriel::NetInterfaceInfo> kSecond =
      info.GetNetworkInterfaces(kNetDev);
  ASSERT_EQ(kSecond.size(), 2U);
  EXPECT_GT(kSecond[0].rx_mb_s, 0.0);
  EXPECT_GT(kSecond[0].tx_mb_s, kSecond[0].rx_mb_s);
  EXPECT_EQ(kSecond[1].rx_mb_s, 0.0);
  EXPECT_EQ(kSecond[1].tx_mb_s, 0.0);
  EXPECT_EQ(info.SelectedNetworkInterface(), "eth1");

  WriteTextFile(kNetDev,
                kHeader + line("eth0", 500, 600) + line("eth1", 5000, 6000));
  const std::vector<tauriel::NetInterfaceInfo> kReset =
      info.GetNetworkInterfaces(kNetDev);
  ASSERT_EQ(kReset.size(), 2U);
  EXPECT_EQ(kReset[0].rx_bytes, 500U);
  EXPECT_EQ(kReset[0].tx_bytes, 600U);
  EXPECT_EQ(kReset[0].rx_mb_s, 0.0);
  EXPECT_EQ(kReset[0].tx_mb_s, 0.0);

  WriteTextFile(kNetDev, kHeader + line("eth0", 1500, 1600));
  const std::vector<tauriel::NetInterfaceInfo> kVanished =
      info.GetNetworkInterfaces(kNetDev);
  ASSERT_EQ(kVanished.size(), 1U);
  EXPECT_EQ(kVanished[0].interface, "eth0");
  EXPECT_EQ(info.SelectedNetworkInterface(), "eth0");
  std::filesystem::remove_all(kRoot);
}

TEST(NetworkInterfaces, EmptyFixtureYieldsNoRows) {
  const std::string kRoot = MakeTempRoot();
  ASSERT_FALSE(kRoot.empty());
  const std::string kNetDev = kRoot + "/net_dev";
  WriteTextFile(kNetDev, "");
  tauriel::NetworkMonitor info;
  EXPECT_TRUE(info.GetNetworkInterfaces(kNetDev).empty());
  EXPECT_TRUE(info.SelectedNetworkInterface().empty());
  std::filesystem::remove_all(kRoot);
}

TEST(NetworkInterfaces, LiveListIncludesLoopbackWithAddress) {
  tauriel::NetworkMonitor info;
  const std::vector<tauriel::NetInterfaceInfo> kRows =
      info.GetNetworkInterfaces();
  ASSERT_FALSE(kRows.empty());
  bool found_lo = false;
  for (const tauriel::NetInterfaceInfo& row : kRows) {
    if (row.interface != "lo") {
      continue;
    }
    found_lo = true;
    EXPECT_FALSE(row.operstate.empty());
    bool has_loopback_ip = false;
    for (const std::string& addr : row.addresses) {
      if (addr == "127.0.0.1") {
        has_loopback_ip = true;
      }
    }
    EXPECT_TRUE(has_loopback_ip);
  }
  EXPECT_TRUE(found_lo);
}

TEST(NetworkRoute, LiveRouteReadableOnLinux) {
  EXPECT_TRUE(NetworkMonitor::GetNetworkRoute().available);
}

TEST(GetNetStaticInfo, LoopbackHasNoDevice) {
  const tauriel::NetStaticInfo kInfo = NetworkMonitor::GetNetStaticInfo("lo");
  EXPECT_EQ(kInfo.interface, "lo");
  EXPECT_EQ(kInfo.type, "Loopback");
  EXPECT_TRUE(kInfo.driver.empty());
  EXPECT_TRUE(kInfo.bus.empty());
  EXPECT_TRUE(kInfo.vendor_id.empty());
  EXPECT_TRUE(kInfo.device_id.empty());
  EXPECT_FALSE(kInfo.mac.empty());
  EXPECT_FALSE(kInfo.mtu.empty());
  EXPECT_FALSE(kInfo.operstate.empty());
  EXPECT_TRUE(kInfo.speed.empty());
  EXPECT_TRUE(kInfo.duplex.empty());
}

TEST(GetNetStaticInfo, MissingInterfaceYieldsEmpty) {
  const tauriel::NetStaticInfo kInfo =
      NetworkMonitor::GetNetStaticInfo("tauriel-nope0");
  EXPECT_EQ(kInfo.interface, "tauriel-nope0");
  EXPECT_TRUE(kInfo.driver.empty());
  EXPECT_TRUE(kInfo.type.empty());
  EXPECT_TRUE(kInfo.bus.empty());
  EXPECT_TRUE(kInfo.mac.empty());
  EXPECT_TRUE(kInfo.speed.empty());
}

TEST(NormalizeLinkSpeed, AcceptsCanonicalPositiveDecimalsOnly) {
  EXPECT_EQ(NetworkMonitor::NormalizeLinkSpeed("1000\n"), "1000");
  EXPECT_EQ(NetworkMonitor::NormalizeLinkSpeed(" 2500 \n"), "2500");
  EXPECT_EQ(NetworkMonitor::NormalizeLinkSpeed("117.0"), "117");
  EXPECT_EQ(NetworkMonitor::NormalizeLinkSpeed("866.7"), "866.7");
  EXPECT_EQ(NetworkMonitor::NormalizeLinkSpeed("000100"), "100");
  EXPECT_TRUE(NetworkMonitor::NormalizeLinkSpeed("").empty());
  EXPECT_TRUE(NetworkMonitor::NormalizeLinkSpeed("\n").empty());
  EXPECT_TRUE(NetworkMonitor::NormalizeLinkSpeed("-1\n").empty());
  EXPECT_TRUE(NetworkMonitor::NormalizeLinkSpeed("0\n").empty());
  EXPECT_TRUE(NetworkMonitor::NormalizeLinkSpeed("0.0\n").empty());
  EXPECT_TRUE(NetworkMonitor::NormalizeLinkSpeed("unknown\n").empty());
  EXPECT_TRUE(NetworkMonitor::NormalizeLinkSpeed("abc\n").empty());
  EXPECT_TRUE(NetworkMonitor::NormalizeLinkSpeed("1000x\n").empty());
  EXPECT_TRUE(NetworkMonitor::NormalizeLinkSpeed("+100").empty());
  EXPECT_TRUE(NetworkMonitor::NormalizeLinkSpeed("1e3").empty());
  EXPECT_TRUE(NetworkMonitor::NormalizeLinkSpeed("1.2.3").empty());
  EXPECT_TRUE(NetworkMonitor::NormalizeLinkSpeed("100.").empty());
  EXPECT_TRUE(NetworkMonitor::NormalizeLinkSpeed(".5").empty());
  EXPECT_TRUE(NetworkMonitor::NormalizeLinkSpeed("9999999999").empty());
}

TEST(NormalizeDuplex, AcceptsFullAndHalfOnly) {
  EXPECT_EQ(NetworkMonitor::NormalizeDuplex("full\n"), "full");
  EXPECT_EQ(NetworkMonitor::NormalizeDuplex(" HALF \n"), "half");
  EXPECT_TRUE(NetworkMonitor::NormalizeDuplex("").empty());
  EXPECT_TRUE(NetworkMonitor::NormalizeDuplex("\n").empty());
  EXPECT_TRUE(NetworkMonitor::NormalizeDuplex("unknown\n").empty());
  EXPECT_TRUE(NetworkMonitor::NormalizeDuplex("UNKNOWN\n").empty());
  EXPECT_TRUE(NetworkMonitor::NormalizeDuplex("garbage\n").empty());
}

TEST(ParseIwLinkSpeed, ExtractsRxTxBitrates) {
  const std::string kConnected =
      "Connected to 0a:85:6c:3a:6f:6b (on wlan0)\n"
      "\tSSID: Teman Kenangan\n"
      "\trx bitrate: 117.0 MBit/s VHT-MCS 6 VHT-NSS 2\n"
      "\ttx bitrate: 26.0 MBit/s VHT-MCS 1 VHT-NSS 2\n";
  EXPECT_EQ(NetworkMonitor::ParseIwLinkSpeed(kConnected), "117/26");
  EXPECT_EQ(NetworkMonitor::ParseIwLinkSpeed(
                "\trx bitrate: 96.3 MBit/s VHT-MCS 9 short GI VHT-NSS 1\n"),
            "96.3");
  EXPECT_EQ(NetworkMonitor::ParseIwLinkSpeed(
                "\trx bitrate: 866.7 MBit/s VHT-MCS 9\r\n"),
            "866.7");
  EXPECT_EQ(
      NetworkMonitor::ParseIwLinkSpeed("\ttx bitrate: 39.0 MBit/s VHT-MCS 2\n"),
      "39");
  EXPECT_EQ(NetworkMonitor::ParseIwLinkSpeed("\tbitrate: 54.0 MBit/s\n"), "54");
}

TEST(ParseIwLinkSpeed, RejectsDisconnectedAndMalformedInput) {
  EXPECT_TRUE(NetworkMonitor::ParseIwLinkSpeed("Not connected.\n").empty());
  EXPECT_TRUE(NetworkMonitor::ParseIwLinkSpeed("").empty());
  EXPECT_TRUE(NetworkMonitor::ParseIwLinkSpeed("garbage\n").empty());
  EXPECT_TRUE(
      NetworkMonitor::ParseIwLinkSpeed("\trx bitrate: nope MBit/s\n").empty());
  EXPECT_TRUE(
      NetworkMonitor::ParseIwLinkSpeed("\trx bitrate: 117.0 MBits\n").empty());
  EXPECT_TRUE(
      NetworkMonitor::ParseIwLinkSpeed("\trx bitrate: 117.0\n").empty());
  EXPECT_TRUE(
      NetworkMonitor::ParseIwLinkSpeed("\trx bitrate: -5.0 MBit/s\n").empty());
  EXPECT_TRUE(
      NetworkMonitor::ParseIwLinkSpeed("\trx bitrate: 0.0 MBit/s\n").empty());
  EXPECT_TRUE(
      NetworkMonitor::ParseIwLinkSpeed("\trx bitrate: nan MBit/s\n").empty());
  EXPECT_EQ(NetworkMonitor::ParseIwLinkSpeed(
                "\trx bitrate: nope MBit/s\n\ttx bitrate: 26.0 MBit/s\n"),
            "26");
}

TEST(GetNetStaticInfo, FixtureNormalizesWiredSentinelsAndKeepsValid) {
  NetSysfsFixture fx;
  ASSERT_FALSE(fx.root.empty());
  fx.AddInterface("eno1");
  WriteTextFile(fx.Path("eno1/type"), "1\n");
  WriteTextFile(fx.Path("eno1/operstate"), "down\n");
  WriteTextFile(fx.Path("eno1/speed"), "-1\n");
  WriteTextFile(fx.Path("eno1/duplex"), "unknown\n");
  g_iw_probe_calls = 0;
  tauriel::NetStaticInfo info =
      NetworkMonitor::GetNetStaticInfoFrom(fx.root, "eno1", FakeIwConnected);
  EXPECT_EQ(info.type, "Ethernet");
  EXPECT_TRUE(info.speed.empty());
  EXPECT_TRUE(info.duplex.empty());
  EXPECT_EQ(g_iw_probe_calls, 0);

  WriteTextFile(fx.Path("eno1/speed"), "1000\n");
  WriteTextFile(fx.Path("eno1/duplex"), "full\n");
  info = NetworkMonitor::GetNetStaticInfoFrom(fx.root, "eno1", FakeIwConnected);
  EXPECT_EQ(info.speed, "1000");
  EXPECT_EQ(info.duplex, "full");
  EXPECT_EQ(g_iw_probe_calls, 0);
}

TEST(GetNetStaticInfo, FixtureWirelessUnreadableSysfsFallsBackToIw) {
  NetSysfsFixture fx;
  ASSERT_FALSE(fx.root.empty());
  fx.AddInterface("wlan0", true);
  WriteTextFile(fx.Path("wlan0/type"), "1\n");
  WriteTextFile(fx.Path("wlan0/operstate"), "up\n");
  // A directory makes ReadSysfsLine fail like the kernel EINVAL on wireless
  // speed/duplex attributes.
  std::filesystem::create_directories(fx.Path("wlan0/speed"));
  std::filesystem::create_directories(fx.Path("wlan0/duplex"));
  g_iw_probe_calls = 0;
  const tauriel::NetStaticInfo info =
      NetworkMonitor::GetNetStaticInfoFrom(fx.root, "wlan0", FakeIwConnected);
  EXPECT_EQ(info.type, "Wi-Fi");
  EXPECT_EQ(info.operstate, "up");
  EXPECT_EQ(info.speed, "117/26");
  EXPECT_TRUE(info.duplex.empty());
  EXPECT_EQ(g_iw_probe_calls, 1);
}

TEST(GetNetStaticInfo, FixtureWirelessDisconnectedOrMalformedYieldsEmpty) {
  NetSysfsFixture fx;
  ASSERT_FALSE(fx.root.empty());
  fx.AddInterface("wlan0", true);
  WriteTextFile(fx.Path("wlan0/type"), "1\n");
  g_iw_probe_calls = 0;
  tauriel::NetStaticInfo info = NetworkMonitor::GetNetStaticInfoFrom(
      fx.root, "wlan0", FakeIwDisconnected);
  EXPECT_EQ(info.type, "Wi-Fi");
  EXPECT_TRUE(info.speed.empty());
  EXPECT_TRUE(info.duplex.empty());
  info =
      NetworkMonitor::GetNetStaticInfoFrom(fx.root, "wlan0", FakeIwMalformed);
  EXPECT_EQ(info.type, "Wi-Fi");
  EXPECT_TRUE(info.speed.empty());
  EXPECT_TRUE(info.duplex.empty());
  EXPECT_EQ(g_iw_probe_calls, 2);
}

TEST(GetNetStaticInfo, FixtureWirelessWithoutProbeYieldsEmpty) {
  NetSysfsFixture fx;
  ASSERT_FALSE(fx.root.empty());
  fx.AddInterface("wlan0", true);
  WriteTextFile(fx.Path("wlan0/type"), "1\n");
  const tauriel::NetStaticInfo info =
      NetworkMonitor::GetNetStaticInfoFrom(fx.root, "wlan0");
  EXPECT_EQ(info.type, "Wi-Fi");
  EXPECT_TRUE(info.speed.empty());
  EXPECT_TRUE(info.duplex.empty());
}

TEST(GetNetStaticInfo, FixtureWirelessValidSysfsSpeedSkipsProbe) {
  NetSysfsFixture fx;
  ASSERT_FALSE(fx.root.empty());
  fx.AddInterface("wlan0", true);
  WriteTextFile(fx.Path("wlan0/type"), "1\n");
  WriteTextFile(fx.Path("wlan0/speed"), "866\n");
  WriteTextFile(fx.Path("wlan0/duplex"), "full\n");
  g_iw_probe_calls = 0;
  const tauriel::NetStaticInfo info =
      NetworkMonitor::GetNetStaticInfoFrom(fx.root, "wlan0", FakeIwConnected);
  EXPECT_EQ(info.speed, "866");
  EXPECT_EQ(info.duplex, "full");
  EXPECT_EQ(g_iw_probe_calls, 0);
}

}  // namespace
