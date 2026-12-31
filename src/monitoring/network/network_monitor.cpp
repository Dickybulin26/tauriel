#include "tauriel/monitoring/network/network_monitor.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <netinet/in.h>
#include <poll.h>
#include <spawn.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <fstream>
#include <limits>
#include <map>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "tauriel/core/text_utils.hpp"

namespace tauriel {

namespace {

constexpr double kBytesPerMb = 1024.0 * 1024.0;
constexpr std::size_t kIwMaxOutputBytes = std::size_t{16} * 1024U;
constexpr int kIwTimeoutMs = 300;

bool IsAsciiSpace(char ch) {
  return ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == '\f' ||
         ch == '\v';
}

std::string_view TrimAsciiWhitespace(std::string_view text) {
  while (!text.empty() && IsAsciiSpace(text.front())) {
    text.remove_prefix(1);
  }
  while (!text.empty() && IsAsciiSpace(text.back())) {
    text.remove_suffix(1);
  }
  return text;
}

bool SafeSysfsInterfaceName(const std::string& iface) {
  if (iface.empty() || iface == "." || iface == "..") {
    return false;
  }
  return iface.find('/') == std::string::npos &&
         iface.find('\0') == std::string::npos;
}

bool ValidIwInterfaceName(const std::string& iface) {
  if (iface.empty() || iface.size() > 15U || iface.front() == '-' ||
      iface == "." || iface == "..") {
    return false;
  }
  return !std::ranges::any_of(iface, [](char ch) {
    return ch == '/' || ch == ':' || ch == '\0' || IsAsciiSpace(ch);
  });
}

const char* FindIwExecutable() {
  static constexpr std::array<const char*, 4> kCandidates = {
      "/usr/bin/iw",
      "/usr/sbin/iw",
      "/bin/iw",
      "/sbin/iw",
  };
  for (const char* path : kCandidates) {
    struct stat info{};
    if (::stat(path, &info) == 0 && S_ISREG(info.st_mode) &&
        ::access(path, X_OK) == 0) {
      return path;
    }
  }
  return nullptr;
}

class ScopedFd {
 public:
  explicit ScopedFd(int fd) : fd_(fd) {}

  ~ScopedFd() noexcept { Close(); }

  ScopedFd(const ScopedFd&) = delete;
  ScopedFd& operator=(const ScopedFd&) = delete;
  ScopedFd(ScopedFd&&) = delete;
  ScopedFd& operator=(ScopedFd&&) = delete;

  [[nodiscard]] int Get() const { return fd_; }

  void Close() noexcept {
    if (fd_ >= 0) {
      static_cast<void>(::close(fd_));
      fd_ = -1;
    }
  }

 private:
  int fd_ = -1;
};

void KillAndReap(pid_t pid) {
  static_cast<void>(::kill(pid, SIGKILL));
  int status = 0;
  pid_t waited = -1;
  do {
    waited = ::waitpid(pid, &status, 0);
  } while (waited < 0 && errno == EINTR);
}

int ReapChildUntil(pid_t pid, std::chrono::steady_clock::time_point deadline) {
  while (true) {
    int status = 0;
    const pid_t kResult = ::waitpid(pid, &status, WNOHANG);
    if (kResult == pid) {
      return status;
    }
    if (kResult < 0 && errno != EINTR) {
      return -1;
    }
    if (std::chrono::steady_clock::now() >= deadline) {
      KillAndReap(pid);
      return -1;
    }
    static_cast<void>(::poll(nullptr, 0, 1));
  }
}

std::optional<pid_t> SpawnIwLink(const char* iw, const std::string& iface,
                                 int child_stdout_fd) {
  posix_spawn_file_actions_t actions;
  if (::posix_spawn_file_actions_init(&actions) != 0) {
    return std::nullopt;
  }
  int action_rc = ::posix_spawn_file_actions_addopen(&actions, STDIN_FILENO,
                                                     "/dev/null", O_RDONLY, 0);
  if (action_rc == 0) {
    action_rc = ::posix_spawn_file_actions_addopen(&actions, STDERR_FILENO,
                                                   "/dev/null", O_WRONLY, 0);
  }
  if (action_rc == 0) {
    action_rc = ::posix_spawn_file_actions_adddup2(&actions, child_stdout_fd,
                                                   STDOUT_FILENO);
  }
  if (action_rc != 0) {
    static_cast<void>(::posix_spawn_file_actions_destroy(&actions));
    return std::nullopt;
  }

  std::string arg_path = iw;
  std::string arg_dev = "dev";
  std::string arg_iface = iface;
  std::string arg_link = "link";
  std::array<char*, 5> argv = {
      arg_path.data(), arg_dev.data(), arg_iface.data(),
      arg_link.data(), nullptr,
  };
  pid_t pid = -1;
  const int kSpawnRc = ::posix_spawn(&pid, arg_path.c_str(), &actions, nullptr,
                                     argv.data(), environ);
  static_cast<void>(::posix_spawn_file_actions_destroy(&actions));
  if (kSpawnRc != 0 || pid <= 0) {
    return std::nullopt;
  }
  return pid;
}

bool ReadProcessOutput(int fd, std::chrono::steady_clock::time_point deadline,
                       std::string* output) {
  std::array<char, 4096> buffer{};
  while (true) {
    const auto kNow = std::chrono::steady_clock::now();
    if (kNow >= deadline) {
      return false;
    }
    const auto kRemaining =
        std::chrono::duration_cast<std::chrono::milliseconds>(deadline - kNow)
            .count();
    const int kPollMs = std::max(1, static_cast<int>(kRemaining));
    pollfd descriptor{};
    descriptor.fd = fd;
    descriptor.events = POLLIN;
    const int kPoll = ::poll(&descriptor, 1, kPollMs);
    if (kPoll < 0) {
      if (errno == EINTR) {
        continue;
      }
      return false;
    }
    if (kPoll == 0) {
      return false;
    }
    const ssize_t kRead = ::read(fd, buffer.data(), buffer.size());
    if (kRead < 0) {
      if (errno == EINTR) {
        continue;
      }
      return false;
    }
    if (kRead == 0) {
      return true;
    }
    if (output->size() + static_cast<std::size_t>(kRead) > kIwMaxOutputBytes) {
      return false;
    }
    output->append(buffer.data(), static_cast<std::size_t>(kRead));
  }
}

// Safe direct-exec probe: fixed iw candidates, argv only, no shell, bounded
// output and timeout, and deterministic child reaping on every path.
std::string RunIwDevLink(const std::string& iface) {
  if (!ValidIwInterfaceName(iface)) {
    return {};
  }
  const char* const kIw = FindIwExecutable();
  if (kIw == nullptr) {
    return {};
  }
  std::array<int, 2> pipe_fds = {-1, -1};
  if (::pipe2(pipe_fds.data(), O_CLOEXEC) != 0) {
    return {};
  }
  ScopedFd read_fd(pipe_fds[0]);
  ScopedFd write_fd(pipe_fds[1]);

  const std::optional<pid_t> kPid = SpawnIwLink(kIw, iface, write_fd.Get());
  if (!kPid.has_value()) {
    return {};
  }
  write_fd.Close();

  const auto kDeadline = std::chrono::steady_clock::now() +
                         std::chrono::milliseconds(kIwTimeoutMs);
  std::string output;
  if (!ReadProcessOutput(read_fd.Get(), kDeadline, &output)) {
    KillAndReap(*kPid);
    return {};
  }
  const int kStatus = ReapChildUntil(*kPid, kDeadline);
  if (kStatus < 0 || !WIFEXITED(kStatus) || WEXITSTATUS(kStatus) != 0) {
    return {};
  }
  return output;
}

std::string ParseIwBitrateValue(std::string_view text) {
  const std::string_view kValue = TrimAsciiWhitespace(text);
  const auto kNumberEnd = kValue.find_first_of(" \t");
  if (kNumberEnd == std::string_view::npos || kNumberEnd + 1 >= kValue.size()) {
    return {};
  }
  const std::string_view kNumber = kValue.substr(0, kNumberEnd);
  const std::string_view kRest =
      TrimAsciiWhitespace(kValue.substr(kNumberEnd + 1));
  const auto kUnitEnd = kRest.find_first_of(" \t");
  const std::string_view kUnit = kRest.substr(0, kUnitEnd);
  if (kUnit != "MBit/s") {
    return {};
  }
  return NetworkMonitor::NormalizeLinkSpeed(kNumber);
}

std::string NetInterfaceName(const std::string& line, std::size_t colon) {
  const auto kFirst = line.find_first_not_of(' ');
  if (kFirst == std::string::npos || kFirst >= colon) {
    return {};
  }
  return line.substr(kFirst, colon - kFirst);
}

std::optional<std::uint64_t> ParseHexField(std::string_view text) {
  if (text.empty()) {
    return std::nullopt;
  }
  std::uint64_t value = 0;
  const auto [kPtr, kEc] =
      std::from_chars(text.data(), text.data() + text.size(), value, 16);
  if (kEc != std::errc{} || kPtr != text.data() + text.size() ||
      value > std::numeric_limits<std::uint32_t>::max()) {
    return std::nullopt;
  }
  return value;
}

std::string FormatRouteGateway(std::uint64_t value) {
  std::ostringstream out;
  out << (value & 0xFFU) << '.' << ((value >> 8U) & 0xFFU) << '.'
      << ((value >> 16U) & 0xFFU) << '.' << ((value >> 24U) & 0xFFU);
  return out.str();
}

// IPv4/IPv6 addresses per interface from getifaddrs; no fork or shell.
std::map<std::string, std::vector<std::string>> ReadInterfaceAddresses() {
  std::map<std::string, std::vector<std::string>> addrs;
  ifaddrs* list = nullptr;
  if (getifaddrs(&list) != 0) {
    return addrs;
  }
  for (ifaddrs* entry = list; entry != nullptr; entry = entry->ifa_next) {
    if (entry->ifa_addr == nullptr || entry->ifa_name == nullptr) {
      continue;
    }
    const int kFamily = entry->ifa_addr->sa_family;
    if (kFamily != AF_INET && kFamily != AF_INET6) {
      continue;
    }
    const void* raw = nullptr;
    if (kFamily == AF_INET) {
      raw = &reinterpret_cast<const sockaddr_in*>(entry->ifa_addr)->sin_addr;
    } else {
      raw = &reinterpret_cast<const sockaddr_in6*>(entry->ifa_addr)->sin6_addr;
    }
    std::array<char, INET6_ADDRSTRLEN> buf{};
    if (inet_ntop(kFamily, raw, buf.data(), buf.size()) == nullptr) {
      continue;
    }
    auto& list_for_iface = addrs[entry->ifa_name];
    const std::string kAddr(buf.data());
    if (std::ranges::find(list_for_iface, kAddr) == list_for_iface.end()) {
      list_for_iface.push_back(kAddr);
    }
  }
  freeifaddrs(list);
  return addrs;
}

}  // namespace

std::vector<NetCounters> NetworkMonitor::ParseProcNetDev(
    const std::string& content) {
  std::vector<NetCounters> rows;
  std::istringstream stream(content);
  std::string line;
  while (std::getline(stream, line)) {
    const auto kColon = line.find(':');
    if (kColon == std::string::npos) {
      continue;
    }
    const std::string kName = NetInterfaceName(line, kColon);
    if (kName.empty()) {
      continue;
    }
    std::istringstream fields_stream(line.substr(kColon + 1));
    // rx: bytes packets errs drop fifo frame compressed multicast
    // tx: bytes packets errs drop fifo colls carrier compressed
    std::array<std::uint64_t, 16> fields{};
    bool complete = true;
    for (std::uint64_t& field : fields) {
      if (!(fields_stream >> field)) {
        complete = false;
        break;
      }
    }
    if (!complete) {
      continue;
    }
    rows.push_back({
        .interface = kName,
        .rx_bytes = fields[0],
        .tx_bytes = fields[8],
    });
  }
  return rows;
}

NetInterfaceInfo NetworkMonitor::SampleNetInterface(
    const NetCounters& counter,
    const std::map<std::string, std::vector<std::string>>& addresses,
    std::chrono::steady_clock::time_point now) {
  NetInterfaceInfo info;
  info.interface = counter.interface;
  const NetStaticInfo kStatic = GetNetStaticInfo(counter.interface);
  info.type = kStatic.type;
  info.operstate = kStatic.operstate;
  info.speed = kStatic.speed;
  const auto kAddrIt = addresses.find(counter.interface);
  if (kAddrIt != addresses.end()) {
    info.addresses = kAddrIt->second;
  }
  info.rx_bytes = counter.rx_bytes;
  info.tx_bytes = counter.tx_bytes;

  const auto kPrevIt = net_prev_.find(counter.interface);
  if (kPrevIt != net_prev_.end()) {
    const double kElapsed =
        std::chrono::duration<double>(now - kPrevIt->second.time).count();
    if (kElapsed > 0 && counter.rx_bytes >= kPrevIt->second.rx_bytes &&
        counter.tx_bytes >= kPrevIt->second.tx_bytes) {
      info.rx_mb_s =
          static_cast<double>(counter.rx_bytes - kPrevIt->second.rx_bytes) /
          kElapsed / kBytesPerMb;
      info.tx_mb_s =
          static_cast<double>(counter.tx_bytes - kPrevIt->second.tx_bytes) /
          kElapsed / kBytesPerMb;
    }
  }
  net_prev_[counter.interface] = {
      .rx_bytes = counter.rx_bytes,
      .tx_bytes = counter.tx_bytes,
      .time = now,
  };
  return info;
}

void NetworkMonitor::SelectNetworkInterfaceIfNeeded(
    const std::vector<NetInterfaceInfo>& rows) {
  const bool kSelectedPresent =
      std::ranges::any_of(rows, [this](const NetInterfaceInfo& row) {
        return row.interface == net_iface_;
      });
  if (!net_iface_.empty() && kSelectedPresent) {
    return;
  }
  net_iface_.clear();
  for (const NetInterfaceInfo& row : rows) {
    if (row.interface != "lo" && row.operstate == "up") {
      net_iface_ = row.interface;
      return;
    }
  }
  for (const NetInterfaceInfo& row : rows) {
    if (row.interface != "lo") {
      net_iface_ = row.interface;
      return;
    }
  }
}

std::vector<NetInterfaceInfo> NetworkMonitor::GetNetworkInterfaces(
    const std::string& proc_net_dev) {
  std::ifstream netdev(proc_net_dev);
  if (!netdev) {
    net_prev_.clear();
    return {};
  }
  std::ostringstream buffer;
  buffer << netdev.rdbuf();
  const std::vector<NetCounters> kCounters = ParseProcNetDev(buffer.str());

  const auto kNow = std::chrono::steady_clock::now();
  const auto kAddresses = ReadInterfaceAddresses();
  std::vector<NetInterfaceInfo> rows;
  rows.reserve(kCounters.size());
  for (const NetCounters& counter : kCounters) {
    rows.push_back(SampleNetInterface(counter, kAddresses, kNow));
  }

  for (auto it = net_prev_.begin(); it != net_prev_.end();) {
    const bool kPresent = std::ranges::any_of(
        kCounters,
        [&it](const NetCounters& c) { return c.interface == it->first; });
    if (kPresent) {
      ++it;
    } else {
      it = net_prev_.erase(it);
    }
  }
  SelectNetworkInterfaceIfNeeded(rows);
  return rows;
}

void NetworkMonitor::SetNetworkInterface(const std::string& name) {
  net_iface_ = name;
}

std::string NetworkMonitor::SelectedNetworkInterface() const {
  return net_iface_;
}

NetRate NetworkMonitor::GetNetworkIo() {
  const std::vector<NetInterfaceInfo> kRows = GetNetworkInterfaces();
  NetRate rate;
  for (const NetInterfaceInfo& row : kRows) {
    if (row.interface == net_iface_) {
      rate.interface = row.interface;
      rate.rx_mb_s = row.rx_mb_s;
      rate.tx_mb_s = row.tx_mb_s;
      return rate;
    }
  }
  return rate;
}

NetConnectionStatus NetworkMonitor::ParseProcNetRoute(
    const std::string& content) {
  NetConnectionStatus status;
  if (content.empty()) {
    return status;
  }
  std::istringstream stream(content);
  std::string line;
  bool header_seen = false;
  while (std::getline(stream, line)) {
    std::istringstream fields(line);
    std::string iface;
    std::string destination;
    std::string gateway;
    std::string flags;
    std::string refcnt;
    std::string use;
    std::string metric;
    std::string mask;
    std::string mtu;
    std::string window;
    std::string irtt;
    if (!(fields >> iface >> destination >> gateway >> flags >> refcnt >> use >>
          metric >> mask >> mtu >> window >> irtt)) {
      continue;
    }
    if (iface == "Iface" && destination == "Destination") {
      header_seen = true;
      continue;
    }
    const auto kDest = ParseHexField(destination);
    const auto kMask = ParseHexField(mask);
    const auto kFlags = ParseHexField(flags);
    const auto kGateway = ParseHexField(gateway);
    if (!kDest || !kMask || !kFlags || !kGateway) {
      continue;
    }
    status.available = true;
    if (!status.connected && *kDest == 0 && *kMask == 0 &&
        (*kFlags & 0x1U) != 0) {
      status.connected = true;
      status.interface = iface;
      status.gateway =
          *kGateway == 0 ? std::string{} : FormatRouteGateway(*kGateway);
    }
  }
  if (header_seen) {
    status.available = true;
  }
  return status;
}

NetConnectionStatus NetworkMonitor::GetNetworkRoute() {
  std::ifstream route("/proc/net/route");
  if (!route) {
    return {};
  }
  std::ostringstream buffer;
  buffer << route.rdbuf();
  return ParseProcNetRoute(buffer.str());
}

std::string NetworkMonitor::ParseNetTypeLabel(const std::string& arphrd_code,
                                              bool has_wireless) {
  if (has_wireless) {
    return "Wi-Fi";
  }
  if (arphrd_code == "1") {
    return "Ethernet";
  }
  if (arphrd_code == "772") {
    return "Loopback";
  }
  return arphrd_code;
}

std::string NetworkMonitor::NormalizeLinkSpeed(std::string_view raw) {
  const std::string_view kText = TrimAsciiWhitespace(raw);
  if (kText.empty()) {
    return {};
  }
  const auto kDot = kText.find('.');
  std::string_view integer = kText;
  std::string_view fraction;
  if (kDot != std::string_view::npos) {
    if (kText.find('.', kDot + 1) != std::string_view::npos) {
      return {};
    }
    integer = kText.substr(0, kDot);
    fraction = kText.substr(kDot + 1);
    if (integer.empty() || fraction.empty()) {
      return {};
    }
  }
  for (char ch : integer) {
    if (ch < '0' || ch > '9') {
      return {};
    }
  }
  for (char ch : fraction) {
    if (ch < '0' || ch > '9') {
      return {};
    }
  }
  const auto kFirstNonZero = integer.find_first_not_of('0');
  if (kFirstNonZero == std::string_view::npos) {
    integer = "0";
  } else {
    integer.remove_prefix(kFirstNonZero);
  }
  const auto kLastNonZero = fraction.find_last_not_of('0');
  if (kLastNonZero == std::string_view::npos) {
    fraction = {};
  } else {
    fraction = fraction.substr(0, kLastNonZero + 1);
  }
  if (integer == "0" && fraction.empty()) {
    return {};
  }
  if (integer.size() > 9U) {
    return {};
  }
  std::string out(integer);
  if (!fraction.empty()) {
    out.push_back('.');
    out.append(fraction.data(), fraction.size());
  }
  return out;
}

std::string NetworkMonitor::NormalizeDuplex(std::string_view raw) {
  const std::string_view kText = TrimAsciiWhitespace(raw);
  std::string lower(kText);
  for (char& ch : lower) {
    if (ch >= 'A' && ch <= 'Z') {
      ch = static_cast<char>(ch - 'A' + 'a');
    }
  }
  if (lower == "full" || lower == "half") {
    return lower;
  }
  return {};
}

std::string NetworkMonitor::ParseIwLinkSpeed(std::string_view iw_link_output) {
  std::string rx;
  std::string tx;
  std::string legacy;
  std::istringstream stream{std::string(iw_link_output)};
  std::string line;
  while (std::getline(stream, line)) {
    const std::string_view kLine = TrimAsciiWhitespace(line);
    const auto kColon = kLine.find(':');
    if (kColon == std::string_view::npos) {
      continue;
    }
    const std::string_view kKey = TrimAsciiWhitespace(kLine.substr(0, kColon));
    const bool kRx = kKey == "rx bitrate";
    const bool kTx = kKey == "tx bitrate";
    if (!kRx && !kTx && kKey != "bitrate") {
      continue;
    }
    const std::string kRate = ParseIwBitrateValue(kLine.substr(kColon + 1));
    if (kRate.empty()) {
      continue;
    }
    if (kRx) {
      if (rx.empty()) {
        rx = kRate;
      }
    } else if (kTx) {
      if (tx.empty()) {
        tx = kRate;
      }
    } else if (legacy.empty()) {
      legacy = kRate;
    }
  }
  if (!rx.empty() && !tx.empty()) {
    return rx + "/" + tx;
  }
  if (!rx.empty()) {
    return rx;
  }
  if (!tx.empty()) {
    return tx;
  }
  return legacy;
}

NetStaticInfo NetworkMonitor::GetNetStaticInfoFrom(
    const std::string& sysfs_root, const std::string& iface,
    IwLinkProbe iw_link_probe) {
  NetStaticInfo info;
  info.interface = iface;
  if (!SafeSysfsInterfaceName(iface)) {
    return info;
  }
  const std::string kBase = sysfs_root + "/" + iface;
  const bool kHasWireless = ::access((kBase + "/wireless").c_str(), F_OK) == 0;
  info.driver = PathBase(SymlinkTarget(kBase + "/device/driver"));
  info.type = ParseNetTypeLabel(ReadSysfsLine(kBase + "/type"), kHasWireless);
  info.bus = PathBase(SymlinkTarget(kBase + "/device"));
  info.vendor_id = ReadSysfsLine(kBase + "/device/vendor");
  info.device_id = ReadSysfsLine(kBase + "/device/device");
  info.mac = ReadSysfsLine(kBase + "/address");
  info.mtu = ReadSysfsLine(kBase + "/mtu");
  info.operstate = ReadSysfsLine(kBase + "/operstate");
  info.speed = NormalizeLinkSpeed(ReadSysfsLine(kBase + "/speed"));
  info.duplex = NormalizeDuplex(ReadSysfsLine(kBase + "/duplex"));
  if (info.speed.empty() && kHasWireless && iw_link_probe != nullptr) {
    info.speed = ParseIwLinkSpeed(iw_link_probe(iface));
  }
  if (info.duplex.empty() && kHasWireless && !info.speed.empty()) {
    // mac80211 does not expose an ethtool duplex attribute. A known Wi-Fi
    // link rate means the interface is associated, so report full duplex.
    info.duplex = "full";
  }
  return info;
}

NetStaticInfo NetworkMonitor::GetNetStaticInfo(const std::string& iface) {
  return GetNetStaticInfoFrom("/sys/class/net", iface, RunIwDevLink);
}

}  // namespace tauriel
