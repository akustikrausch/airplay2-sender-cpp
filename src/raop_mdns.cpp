// SPDX-License-Identifier: Apache-2.0
//
// raop_mdns.cpp -- dns-sd over multicast dns: the codec, the catalog, the browser.
//
// the wire format is rfc 1035 (dns messages, name compression), rfc 6762
// (multicast dns: 224.0.0.251:5353, the QU / cache-flush bits) and rfc 6763
// (dns-sd: PTR -> instance, SRV -> host + port, TXT -> key=value). the airplay
// txt keys and flag bits are the public ones every browser prints
// (`dns-sd -B _raop._tcp`).

#include "raop_mdns.h"
#include "raop_net_shim.h"

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <set>
#include <thread>

namespace fxchain {

namespace {

std::string lowerAscii(std::string s) {
    for (char& c : s) if (c >= 'A' && c <= 'Z') c = char(c + 32);
    return s;
}

std::string joinLabels(const std::vector<std::string>& labels) {
    std::string s;
    for (size_t i = 0; i < labels.size(); ++i) {
        if (i) s += '.';
        s += labels[i];
    }
    return s;
}

bool endsWith(const std::string& s, const std::string& suffix) {
    return s.size() >= suffix.size() && s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
}

// read a (possibly compressed) name at `pos`; on success `pos` sits right
// after the name's in-place bytes (a pointer counts as two).
bool readName(std::span<const uint8_t> d, size_t& pos, std::vector<std::string>& labels) {
    size_t p = pos;
    size_t end = 0;
    bool jumped = false;
    int jumps = 0;
    for (;;) {
        if (p >= d.size()) return false;
        const uint8_t len = d[p];
        if ((len & 0xC0) == 0xC0) {
            if (p + 1 >= d.size()) return false;
            const size_t ptr = (size_t(len & 0x3F) << 8) | d[p + 1];
            if (!jumped) end = p + 2;
            jumped = true;
            if (++jumps > 32 || ptr >= d.size()) return false;   // loops, forward garbage
            p = ptr;
            continue;
        }
        if (len & 0xC0) return false;   // 0x40 / 0x80 extended labels: not in mdns
        ++p;
        if (len == 0) { if (!jumped) end = p; break; }
        if (p + len > d.size()) return false;
        labels.emplace_back(reinterpret_cast<const char*>(d.data() + p), len);
        if (labels.size() > 64) return false;
        p += len;
    }
    pos = end;
    return true;
}

uint16_t rd16(std::span<const uint8_t> d, size_t p) {
    return uint16_t((uint16_t(d[p]) << 8) | d[p + 1]);
}
uint32_t rd32(std::span<const uint8_t> d, size_t p) {
    return (uint32_t(d[p]) << 24) | (uint32_t(d[p + 1]) << 16) | (uint32_t(d[p + 2]) << 8) | d[p + 3];
}
void put16(std::vector<uint8_t>& out, uint16_t v) {
    out.push_back(uint8_t(v >> 8));
    out.push_back(uint8_t(v & 0xFF));
}
void putName(std::vector<uint8_t>& out, const std::string& name) {
    size_t start = 0;
    for (;;) {
        const size_t dot = name.find('.', start);
        const std::string label = name.substr(start, dot == std::string::npos ? std::string::npos : dot - start);
        if (!label.empty()) {
            const size_t n = std::min<size_t>(label.size(), 63);
            out.push_back(uint8_t(n));
            out.insert(out.end(), label.begin(), label.begin() + std::ptrdiff_t(n));
        }
        if (dot == std::string::npos) break;
        start = dot + 1;
    }
    out.push_back(0);
}

bool parseHex(const std::string& s, unsigned long long& out) {
    if (s.empty()) return false;
    char* end = nullptr;
    out = std::strtoull(s.c_str(), &end, 16);
    return end && *end == '\0';
}

std::string txtValue(const std::map<std::string, std::string>& txt, const char* key) {
    const auto it = txt.find(key);
    return it == txt.end() ? std::string() : it->second;
}
bool txtTrue(const std::map<std::string, std::string>& txt, const char* key) {
    const std::string v = lowerAscii(txtValue(txt, key));
    return v == "true" || v == "1" || v == "yes";
}
// "0,1,4" contains 4?
bool csvHas(const std::string& csv, const std::string& item) {
    size_t start = 0;
    for (;;) {
        const size_t comma = csv.find(',', start);
        const std::string part = csv.substr(start, comma == std::string::npos ? std::string::npos : comma - start);
        if (part == item) return true;
        if (comma == std::string::npos) return false;
        start = comma + 1;
    }
}
// "9C20A6D3B2E1" -> "9C:20:A6:D3:B2:E1"; anything else unchanged
std::string colonizeMac(const std::string& s) {
    if (s.size() != 12) return s;
    for (const char c : s) if (!std::isxdigit(static_cast<unsigned char>(c))) return s;
    std::string out;
    for (size_t i = 0; i < 12; i += 2) {
        if (i) out += ':';
        out += char(std::toupper(static_cast<unsigned char>(s[i])));
        out += char(std::toupper(static_cast<unsigned char>(s[i + 1])));
    }
    return out;
}

} // namespace

// ── txt flags ─────────────────────────────────────────────────────────

uint64_t raopParseFeatures(const std::string& txtValue) {
    std::string s;
    for (const char c : txtValue) if (c != ' ') s += c;
    unsigned long long lo = 0, hi = 0;
    const size_t comma = s.find(',');
    if (comma == std::string::npos) return parseHex(s, lo) ? uint64_t(lo) : 0;
    if (!parseHex(s.substr(0, comma), lo)) return 0;
    if (!parseHex(s.substr(comma + 1), hi)) return uint64_t(lo);
    return (uint64_t(hi) << 32) | (uint64_t(lo) & 0xFFFFFFFFull);
}

uint32_t raopParseHexFlags(const std::string& txtValue) {
    unsigned long long v = 0;
    return parseHex(txtValue, v) ? uint32_t(v) : 0;
}

void raopClassifyReceiver(RaopReceiver& r) {
    using Auth = RaopDeviceInfo::Auth;
    // feature bits (ft= / features=) an airplay 2 receiver sets; any of them
    // means the encrypted ap2 path, none means the airplay 1 rtsp path.
    constexpr uint64_t kFtUnifiedMediaControl = 1ull << 38;
    constexpr uint64_t kFtBufferedAudio       = 1ull << 40;
    constexpr uint64_t kFtPtp                 = 1ull << 41;
    constexpr uint64_t kFtHkPairing           = 1ull << 46;
    constexpr uint64_t kFtCoreUtilsPairing    = 1ull << 48;
    constexpr uint64_t kFtUnifiedPairSetup    = 1ull << 51;
    constexpr uint64_t kFtAirplay2 = kFtUnifiedMediaControl | kFtBufferedAudio | kFtPtp
                                   | kFtHkPairing | kFtCoreUtilsPairing | kFtUnifiedPairSetup;
    // status flag bits (sf= / flags=)
    constexpr uint32_t kSfPinRequired            = 1u << 3;   // pre-homekit receivers
    constexpr uint32_t kSfPasswordRequired       = 1u << 7;
    constexpr uint32_t kSfOneTimePairingRequired = 1u << 9;   // 0x200: the apple tv's pin

    r.airplay2 = (r.features & kFtAirplay2) != 0;
    const bool password = r.passwordRequired || (r.statusFlags & kSfPasswordRequired);
    // a mac advertises the one-time-pairing flag as well (sf=0x204 on a
    // Mac15,7) but never shows a pin: it gates by access control and pairs
    // transiently, so the model decides before the flag does.
    const std::string model = lowerAscii(r.model);
    const bool isMac = model.rfind("mac", 0) == 0 || model.rfind("imac", 0) == 0;
    const bool wantsPin = (r.statusFlags & kSfOneTimePairingRequired) && !isMac;
    if (password)                                   r.auth = Auth::Password;
    else if (r.airplay2)                            r.auth = wantsPin ? Auth::HapPin : Auth::HapTransient;
    else if (r.statusFlags & kSfPinRequired)        r.auth = Auth::LegacyPin;
    else if (csvHas(txtValue(r.raopTxt, "et"), "4")) r.auth = Auth::AuthSetup;
    else                                            r.auth = Auth::None;
}

// ── codec ─────────────────────────────────────────────────────────────

namespace raop_mdns {

std::vector<uint8_t> buildQuery(const std::vector<Question>& questions, bool unicastResponse) {
    std::vector<uint8_t> out;
    out.reserve(12 + questions.size() * 32);
    put16(out, 0);                                   // id: 0 for multicast queries
    put16(out, 0);                                   // flags: standard query
    put16(out, uint16_t(questions.size()));          // qdcount
    put16(out, 0); put16(out, 0); put16(out, 0);     // an / ns / ar
    for (const auto& [name, type] : questions) {
        putName(out, name);
        put16(out, type);
        put16(out, uint16_t(1 | (unicastResponse ? 0x8000 : 0)));   // class IN (+ QU)
    }
    return out;
}

bool isResponse(std::span<const uint8_t> msg) {
    return msg.size() >= 12 && (msg[2] & 0x80) != 0;
}

bool parseMessage(std::span<const uint8_t> msg, std::vector<Record>& out) {
    if (msg.size() < 12) return false;
    const uint16_t qd = rd16(msg, 4);
    const uint32_t rrCount = uint32_t(rd16(msg, 6)) + rd16(msg, 8) + rd16(msg, 10);
    size_t pos = 12;
    std::vector<std::string> scratch;
    for (uint16_t i = 0; i < qd; ++i) {
        scratch.clear();
        if (!readName(msg, pos, scratch)) return false;
        if (pos + 4 > msg.size()) return false;
        pos += 4;
    }
    std::vector<Record> parsed;
    parsed.reserve(rrCount);
    for (uint32_t i = 0; i < rrCount; ++i) {
        Record rr;
        if (!readName(msg, pos, rr.labels)) return false;
        if (pos + 10 > msg.size()) return false;
        rr.type = rd16(msg, pos);
        rr.ttl  = rd32(msg, pos + 4);
        const size_t rdlen = rd16(msg, pos + 8);
        pos += 10;
        if (pos + rdlen > msg.size()) return false;
        const size_t rdata = pos, rdEnd = pos + rdlen;
        rr.name = lowerAscii(joinLabels(rr.labels));
        switch (rr.type) {
        case kTypePtr: {
            size_t p = rdata;
            if (!readName(msg, p, rr.targetLabels) || p > rdEnd) return false;
            rr.target = lowerAscii(joinLabels(rr.targetLabels));
            break;
        }
        case kTypeSrv: {
            if (rdlen < 7) return false;
            rr.port = rd16(msg, rdata + 4);
            size_t p = rdata + 6;
            if (!readName(msg, p, rr.targetLabels) || p > rdEnd) return false;
            rr.target = lowerAscii(joinLabels(rr.targetLabels));
            break;
        }
        case kTypeTxt: {
            size_t p = rdata;
            while (p < rdEnd) {
                const size_t len = msg[p++];
                if (p + len > rdEnd) return false;
                const std::string item(reinterpret_cast<const char*>(msg.data() + p), len);
                p += len;
                if (item.empty()) continue;
                const size_t eq = item.find('=');
                const std::string key = lowerAscii(item.substr(0, eq));
                if (!key.empty() && !rr.txt.count(key))   // first occurrence wins (rfc 6763 6.4)
                    rr.txt[key] = eq == std::string::npos ? std::string() : item.substr(eq + 1);
            }
            break;
        }
        case kTypeA: {
            if (rdlen != 4) return false;
            rr.ipv4 = std::to_string(msg[rdata]) + "." + std::to_string(msg[rdata + 1]) + "."
                    + std::to_string(msg[rdata + 2]) + "." + std::to_string(msg[rdata + 3]);
            break;
        }
        default:
            break;   // AAAA, NSEC, ...: carried along by type only
        }
        pos = rdEnd;
        parsed.push_back(std::move(rr));
    }
    out.insert(out.end(), std::make_move_iterator(parsed.begin()), std::make_move_iterator(parsed.end()));
    return true;
}

// ── catalog ───────────────────────────────────────────────────────────

void Catalog::add(const std::vector<Record>& records) {
    const std::string raopSuffix = std::string(".") + kRaopService;
    const std::string airplaySuffix = std::string(".") + kAirplayService;
    auto serviceFor = [&](const std::string& name) -> std::map<std::string, Service>* {
        if (endsWith(name, raopSuffix)) return &raop_;
        if (endsWith(name, airplaySuffix)) return &airplay_;
        return nullptr;
    };
    for (const Record& rr : records) {
        switch (rr.type) {
        case kTypePtr: {
            std::map<std::string, Service>* svc = nullptr;
            if (rr.name == kRaopService) svc = &raop_;
            else if (rr.name == kAirplayService) svc = &airplay_;
            if (!svc || rr.targetLabels.empty()) break;
            Service& s = (*svc)[rr.target];
            if (s.display.empty()) s.display = rr.targetLabels.front();
            break;
        }
        case kTypeSrv: {
            auto* svc = serviceFor(rr.name);
            if (!svc || rr.labels.empty() || rr.port == 0) break;
            Service& s = (*svc)[rr.name];
            s.display = rr.labels.front();
            s.target  = rr.target;
            s.port    = rr.port;
            s.haveSrv = true;
            break;
        }
        case kTypeTxt: {
            auto* svc = serviceFor(rr.name);
            if (!svc || rr.labels.empty()) break;
            Service& s = (*svc)[rr.name];
            if (s.display.empty()) s.display = rr.labels.front();
            s.txt = rr.txt;
            break;
        }
        case kTypeA:
            if (!rr.ipv4.empty()) hosts_[rr.name] = rr.ipv4;
            break;
        default:
            break;
        }
    }
}

std::vector<std::string> Catalog::unresolvedHosts() const {
    std::set<std::string> hosts;
    for (const auto* svc : {&raop_, &airplay_})
        for (const auto& [name, s] : *svc)
            if (s.haveSrv && !s.target.empty() && !hosts_.count(s.target)) hosts.insert(s.target);
    return std::vector<std::string>(hosts.begin(), hosts.end());
}

std::vector<RaopReceiver> Catalog::receivers() const {
    std::vector<RaopReceiver> out;
    std::set<std::string> usedAirplay;
    auto ipOf = [&](const std::string& host) {
        const auto it = hosts_.find(host);
        return it == hosts_.end() ? std::string() : it->second;
    };
    auto finish = [&](RaopReceiver& r) {
        r.model = txtValue(r.raopTxt, "am");
        if (r.model.empty()) r.model = txtValue(r.airplayTxt, "model");
        const std::string ft = txtValue(r.raopTxt, "ft");
        r.features = raopParseFeatures(ft.empty() ? txtValue(r.airplayTxt, "features") : ft);
        const std::string sf = txtValue(r.raopTxt, "sf");
        r.statusFlags = raopParseHexFlags(sf.empty() ? txtValue(r.airplayTxt, "flags") : sf);
        r.passwordRequired = txtTrue(r.raopTxt, "pw") || txtTrue(r.airplayTxt, "pw");
        const std::string apId = txtValue(r.airplayTxt, "deviceid");
        if (!apId.empty()) r.deviceId = apId;
        raopClassifyReceiver(r);
        out.push_back(r);
    };

    for (const auto& [key, s] : raop_) {
        if (!s.haveSrv) continue;   // PTR only: nothing to connect to yet
        RaopReceiver r;
        const size_t at = s.display.find('@');
        r.deviceId = at == std::string::npos ? std::string() : colonizeMac(s.display.substr(0, at));
        r.name     = at == std::string::npos ? s.display : s.display.substr(at + 1);
        r.host     = s.target;
        r.raopPort = s.port;
        r.raopTxt  = s.txt;
        r.ip       = ipOf(s.target);
        // the matching _airplay._tcp instance: same host, preferably the same name
        const Service* match = nullptr;
        std::string matchKey;
        for (const auto& [akey, a] : airplay_) {
            if (!a.haveSrv || usedAirplay.count(akey) || a.target != s.target) continue;
            const bool sameName = lowerAscii(a.display) == lowerAscii(r.name);
            if (!match || sameName) { match = &a; matchKey = akey; }
            if (sameName) break;
        }
        if (match) {
            usedAirplay.insert(matchKey);
            r.airplayPort = match->port;
            r.airplayTxt  = match->txt;
            if (!match->display.empty()) r.name = match->display;
        }
        finish(r);
    }
    for (const auto& [key, a] : airplay_) {   // airplay-only announcements
        if (!a.haveSrv || usedAirplay.count(key)) continue;
        RaopReceiver r;
        r.name        = a.display;
        r.host        = a.target;
        r.airplayPort = a.port;
        r.airplayTxt  = a.txt;
        r.ip          = ipOf(a.target);
        finish(r);
    }
    std::sort(out.begin(), out.end(), [](const RaopReceiver& x, const RaopReceiver& y) {
        return lowerAscii(x.name) < lowerAscii(y.name);
    });
    return out;
}

} // namespace raop_mdns

// ── the browser ───────────────────────────────────────────────────────

std::vector<RaopReceiver> raopBrowseReceivers(const RaopBrowseOptions& options, const RaopLogSink& log) {
    using namespace raop_net;
    using namespace std::chrono;
    auto info = [&](const std::string& m) { if (log) log(RaopLogLevel::Info, m); };
    auto warn = [&](const std::string& m) { if (log) log(RaopLogLevel::Warn, m); };
    [[maybe_unused]] const WinsockInit winsock;
    raop_mdns::Catalog catalog;

    const sock_t fd = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (fd == kBadSock) {
        warn("mdns: socket: " + errorText(lastError()));
        return {};
    }
    int one = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&one), sizeof(one));
#ifdef SO_REUSEPORT
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, reinterpret_cast<const char*>(&one), sizeof(one));
#endif
    in_addr iface{};
    iface.s_addr = htonl(INADDR_ANY);
    if (!options.interfaceIp.empty() && ::inet_pton(AF_INET, options.interfaceIp.c_str(), &iface) != 1) {
        warn("mdns: interface ip '" + options.interfaceIp + "' is not an ipv4 address, using the default");
        iface.s_addr = htonl(INADDR_ANY);
    }

    // share port 5353 with the system's own responder (avahi / mdnsresponder /
    // bonjour) and join the group, so multicast answers reach us. if the port
    // cannot be shared, fall back to an ephemeral port and ask for unicast
    // answers (the QU bit) instead.
    bool unicast = false;
    sockaddr_in local{};
    local.sin_family      = AF_INET;
    local.sin_addr.s_addr = htonl(INADDR_ANY);
    local.sin_port        = htons(5353);
    if (::bind(fd, reinterpret_cast<const sockaddr*>(&local), sizeof(local)) != 0) {
        local.sin_port = 0;
        if (::bind(fd, reinterpret_cast<const sockaddr*>(&local), sizeof(local)) != 0) {
            warn("mdns: bind: " + errorText(lastError()));
            closeSocket(fd);
            return {};
        }
        unicast = true;
        info("mdns: port 5353 is not shareable here, asking for unicast answers");
    } else {
        ip_mreq mreq{};
        ::inet_pton(AF_INET, "224.0.0.251", &mreq.imr_multiaddr);
        mreq.imr_interface = iface;
        if (::setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, reinterpret_cast<const char*>(&mreq), sizeof(mreq)) != 0) {
            warn("mdns: cannot join 224.0.0.251: " + errorText(lastError()) + ", asking for unicast answers");
            unicast = true;
        }
    }
    {
        // rfc 6762: mdns packets carry ttl 255. int on linux / windows, a
        // u_char on the bsds; try both, neither failure is fatal.
        int ttl = 255;
        if (::setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, reinterpret_cast<const char*>(&ttl), sizeof(ttl)) != 0) {
            unsigned char ttl8 = 255;
            ::setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, reinterpret_cast<const char*>(&ttl8), sizeof(ttl8));
        }
        if (iface.s_addr != htonl(INADDR_ANY))
            ::setsockopt(fd, IPPROTO_IP, IP_MULTICAST_IF, reinterpret_cast<const char*>(&iface), sizeof(iface));
    }
    setNonBlocking(fd);

    sockaddr_in group{};
    toSockAddr("224.0.0.251", 5353, group);

    const auto t0 = steady_clock::now();
    const auto deadline = t0 + options.window;
    // ask at 0 / 300 / 1000 ms, then every 700 ms: responders answer a
    // repeated question at most once a second, late joiners get a second chance.
    const milliseconds schedule[] = {milliseconds(0), milliseconds(300), milliseconds(1000)};
    size_t sendIdx = 0;
    auto nextSend = t0;
    uint8_t buf[9000];
    int packets = 0;

    for (;;) {
        const auto now = steady_clock::now();
        if (now >= deadline) break;
        if (now >= nextSend) {
            std::vector<raop_mdns::Question> qs = {
                {raop_mdns::kRaopService, raop_mdns::kTypePtr},
                {raop_mdns::kAirplayService, raop_mdns::kTypePtr}};
            for (const std::string& h : catalog.unresolvedHosts()) qs.push_back({h, raop_mdns::kTypeA});
            const std::vector<uint8_t> pkt = raop_mdns::buildQuery(qs, unicast);
            ::sendto(fd, reinterpret_cast<const char*>(pkt.data()), buflen_t(pkt.size()), kSendFlags,
                     reinterpret_cast<const sockaddr*>(&group), sizeof(group));
            ++sendIdx;
            nextSend = sendIdx < 3 ? t0 + schedule[sendIdx] : nextSend + milliseconds(700);
        }
        const auto wakeAt = std::min(nextSend, deadline);
        const auto left = duration_cast<milliseconds>(wakeAt - steady_clock::now()).count();
        pollfd_t p{};
        p.fd = fd;
        p.events = kPollIn;
        if (pollSockets(&p, 1, int(std::max<long long>(1, std::min<long long>(left, 200)))) <= 0) continue;
        for (int burst = 0; burst < 64; ++burst) {
            sockaddr_in from{};
            socklen_t flen = sizeof(from);
            const auto n = ::recvfrom(fd, reinterpret_cast<char*>(buf), buflen_t(sizeof(buf)), 0,
                                      reinterpret_cast<sockaddr*>(&from), &flen);
            if (n <= 0) break;
            const std::span<const uint8_t> msg(buf, size_t(n));
            if (!raop_mdns::isResponse(msg)) continue;   // our own query looping back, or somebody else's
            std::vector<raop_mdns::Record> records;
            if (raop_mdns::parseMessage(msg, records)) {
                catalog.add(records);
                ++packets;
            }
        }
    }
    closeSocket(fd);
    std::vector<RaopReceiver> out = catalog.receivers();
    info("mdns: " + std::to_string(out.size()) + " receiver(s) from " + std::to_string(packets) + " answer packet(s)");
    return out;
}

} // namespace fxchain
