// SPDX-License-Identifier: Apache-2.0
//
// mdns_tests.cpp -- the dns-sd codec, the catalog and the receiver
// classification, fed with hand-built packets. no network, except the
// optional live round trip at the end (RAOP_MDNS_LIVE_TEST=1), which runs a
// fake responder on the real multicast socket.

#include "raop_mdns.h"
#include "raop_net_shim.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

using namespace fxchain;
using namespace fxchain::raop_mdns;

namespace {

int g_checks = 0, g_failures = 0;
const char* g_test = "";
bool checkImpl(bool ok, const char* what, int line) {
    ++g_checks;
    if (!ok) { ++g_failures; std::printf("  [FAIL] %s  (%s, line %d)\n", what, g_test, line); }
    return ok;
}
#define CHECK(cond, what) checkImpl(bool(cond), what, __LINE__)
#define REQUIRE(cond, what) do { if (!CHECK(cond, what)) return; } while (0)

// ── a tiny dns packet writer with compression pointers ───────────────

struct Pkt {
    std::vector<uint8_t> b;
    void u8(unsigned v)  { b.push_back(uint8_t(v)); }
    void u16(unsigned v) { u8(v >> 8); u8(v & 0xFF); }
    void u32(uint32_t v) { u16(v >> 16); u16(v & 0xFFFF); }
    size_t offset() const { return b.size(); }
    void label(const std::string& s) { u8(unsigned(s.size())); b.insert(b.end(), s.begin(), s.end()); }
    // labels..., then either a terminating zero or a pointer
    size_t name(std::initializer_list<const char*> labels, int ptr = -1) {
        const size_t off = b.size();
        for (const char* l : labels) label(l);
        if (ptr < 0) u8(0); else { u8(0xC0 | unsigned(ptr >> 8)); u8(unsigned(ptr & 0xFF)); }
        return off;
    }
    void header(unsigned flags, unsigned qd, unsigned an, unsigned ns, unsigned ar) {
        u16(0); u16(flags); u16(qd); u16(an); u16(ns); u16(ar);
    }
    // rr body after the owner name: returns the rdlength slot to patch
    size_t rrHead(uint16_t type, uint32_t ttl = 4500, unsigned cls = 0x8001) {
        u16(type); u16(cls); u32(ttl);
        const size_t slot = b.size();
        u16(0);
        return slot;
    }
    void rrTail(size_t slot) {
        const size_t len = b.size() - (slot + 2);
        b[slot] = uint8_t(len >> 8);
        b[slot + 1] = uint8_t(len & 0xFF);
    }
    void txt(std::initializer_list<const char*> items) { for (const char* s : items) label(s); }
    void a(int a1, int a2, int a3, int a4) { u8(unsigned(a1)); u8(unsigned(a2)); u8(unsigned(a3)); u8(unsigned(a4)); }
};

// the packet an apple tv 4k answers a PTR browse with: two PTRs + their
// SRV / TXT + the A record, wired with compression pointers like the real thing.
std::vector<uint8_t> appleTvPacket(const char* raopTxtSf = "sf=0x644", const char* pw = "pw=false") {
    Pkt p;
    p.header(0x8400, 0, 2, 0, 5);
    // answers
    const size_t raopSvc = p.name({"_raop", "_tcp", "local"});
    size_t slot = p.rrHead(kTypePtr, 4500, 1);
    const size_t raopInst = p.name({"9C20A6D3B2E1@Living Room"}, int(raopSvc));
    p.rrTail(slot);
    const size_t apSvc = p.name({"_airplay", "_tcp", "local"});
    slot = p.rrHead(kTypePtr, 4500, 1);
    const size_t apInst = p.name({"Living Room"}, int(apSvc));
    p.rrTail(slot);
    // additionals
    p.name({}, int(raopInst));
    slot = p.rrHead(kTypeSrv);
    p.u16(0); p.u16(0); p.u16(7000);
    const size_t hostName = p.name({"Living-Room", "local"});
    p.rrTail(slot);
    p.name({}, int(raopInst));
    slot = p.rrHead(kTypeTxt);
    p.txt({"txtvers=1", "ch=2", "cn=0,1,2,3", "da=true", "et=0,3,5", "ft=0x4A7FCA00,0x3C155FDE",
           "md=0,1,2", pw, raopTxtSf, "sr=44100", "ss=16", "tp=UDP", "vn=65537", "vs=690.7.1",
           "am=AppleTV14,1", "pk=abcd"});
    p.rrTail(slot);
    p.name({}, int(apInst));
    slot = p.rrHead(kTypeSrv);
    p.u16(0); p.u16(0); p.u16(7000);
    p.name({}, int(hostName));
    p.rrTail(slot);
    p.name({}, int(apInst));
    slot = p.rrHead(kTypeTxt);
    p.txt({"deviceid=9C:20:A6:D3:B2:E1", "features=0x4A7FCA00,0x3C155FDE", "flags=0x644",
           "model=AppleTV14,1", "srcvers=690.7.1", "pi=1234"});
    p.rrTail(slot);
    p.name({}, int(hostName));
    slot = p.rrHead(kTypeA, 120);
    p.a(192, 168, 1, 20);
    p.rrTail(slot);
    return p.b;
}

// a classic airplay-1 receiver (shairport-sync): only _raop._tcp, port 5000.
std::vector<uint8_t> shairportPacket(std::initializer_list<const char*> txt, uint16_t port = 5000,
                                     const char* instance = "AABBCCDDEEFF@Kitchen") {
    Pkt p;
    p.header(0x8400, 0, 1, 0, 3);
    const size_t svc = p.name({"_raop", "_tcp", "local"});
    size_t slot = p.rrHead(kTypePtr, 4500, 1);
    const size_t inst = p.name({instance}, int(svc));
    p.rrTail(slot);
    p.name({}, int(inst));
    slot = p.rrHead(kTypeSrv);
    p.u16(0); p.u16(0); p.u16(port);
    const size_t host = p.name({"kitchen-pi", "local"});
    p.rrTail(slot);
    p.name({}, int(inst));
    slot = p.rrHead(kTypeTxt);
    p.txt(txt);
    p.rrTail(slot);
    p.name({}, int(host));
    slot = p.rrHead(kTypeA, 120);
    p.a(10, 0, 0, 7);
    p.rrTail(slot);
    return p.b;
}

std::vector<RaopReceiver> receiversOf(const std::vector<std::vector<uint8_t>>& packets, bool* allParsed = nullptr) {
    Catalog cat;
    bool ok = true;
    for (const auto& pk : packets) {
        std::vector<Record> recs;
        if (!parseMessage(pk, recs)) ok = false;
        cat.add(recs);
    }
    if (allParsed) *allParsed = ok;
    return cat.receivers();
}

const char* authName(RaopDeviceInfo::Auth a) {
    switch (a) {
    case RaopDeviceInfo::Auth::None: return "None";
    case RaopDeviceInfo::Auth::Password: return "Password";
    case RaopDeviceInfo::Auth::AuthSetup: return "AuthSetup";
    case RaopDeviceInfo::Auth::LegacyPin: return "LegacyPin";
    case RaopDeviceInfo::Auth::HapTransient: return "HapTransient";
    case RaopDeviceInfo::Auth::HapPin: return "HapPin";
    }
    return "?";
}

// ── tests ────────────────────────────────────────────────────────────

void testQuery() {
    g_test = "query";
    const auto q = buildQuery({{kRaopService, kTypePtr}}, false);
    const uint8_t expect[] = {0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0,
                              5, '_', 'r', 'a', 'o', 'p', 4, '_', 't', 'c', 'p', 5, 'l', 'o', 'c', 'a', 'l', 0,
                              0, 12, 0, 1};
    CHECK(q.size() == sizeof(expect) && std::memcmp(q.data(), expect, sizeof(expect)) == 0,
          "PTR query for _raop._tcp.local is byte-exact");
    const auto qu = buildQuery({{kRaopService, kTypePtr}, {"living-room.local", kTypeA}}, true);
    CHECK(qu.size() == sizeof(expect) + 23 && qu[5] == 2 && qu[sizeof(expect) - 2] == 0x80,
          "two questions, QU bit set on class");
    CHECK(!isResponse(q) && isResponse(appleTvPacket()), "QR bit tells queries from responses");
}

void testParseAppleTv() {
    g_test = "parse: apple tv answer";
    std::vector<Record> recs;
    REQUIRE(parseMessage(appleTvPacket(), recs), "parses");
    REQUIRE(recs.size() == 7, "2 answers + 5 additionals");
    CHECK(recs[0].type == kTypePtr && recs[0].name == "_raop._tcp.local"
          && recs[0].target == "9c20a6d3b2e1@living room._raop._tcp.local"
          && recs[0].targetLabels[0] == "9C20A6D3B2E1@Living Room", "PTR: pointer-compressed target, case kept in labels");
    CHECK(recs[2].type == kTypeSrv && recs[2].port == 7000 && recs[2].target == "living-room.local"
          && recs[2].name == "9c20a6d3b2e1@living room._raop._tcp.local", "SRV: port + target through two pointers");
    CHECK(recs[3].type == kTypeTxt && recs[3].txt.at("ft") == "0x4A7FCA00,0x3C155FDE" && recs[3].txt.at("sf") == "0x644"
          && recs[3].txt.at("am") == "AppleTV14,1" && recs[3].txt.size() == 16, "TXT: key=value pairs, lowercase keys");
    CHECK(recs[6].type == kTypeA && recs[6].name == "living-room.local" && recs[6].ipv4 == "192.168.1.20", "A record");
    CHECK(recs[6].ttl == 120 && recs[0].ttl == 4500, "ttl");
}

void testCatalogAppleTv() {
    g_test = "catalog: apple tv";
    bool parsed = false;
    const auto rs = receiversOf({appleTvPacket()}, &parsed);
    REQUIRE(parsed && rs.size() == 1, "one receiver from the raop + airplay pair");
    const RaopReceiver& r = rs[0];
    CHECK(r.name == "Living Room", "friendly name from the airplay instance");
    CHECK(r.deviceId == "9C:20:A6:D3:B2:E1", "device id from the airplay txt");
    CHECK(r.host == "living-room.local" && r.ip == "192.168.1.20", "host + ip");
    CHECK(r.raopPort == 7000 && r.airplayPort == 7000 && r.port() == 7000, "ports");
    CHECK(r.model == "AppleTV14,1", "model from am=");
    CHECK(r.features == 0x3C155FDE4A7FCA00ull, "features: low,high -> 64 bits");
    CHECK(r.statusFlags == 0x644 && !r.passwordRequired, "status flags, no password");
    CHECK(r.airplay2 && r.auth == RaopDeviceInfo::Auth::HapPin, "apple tv (sf 0x200 set) -> airplay 2, on-screen pin");
    CHECK(r.raopTxt.at("tp") == "UDP" && r.airplayTxt.at("pi") == "1234", "both txt records kept");
}

void testCatalogMerging() {
    g_test = "catalog: records across packets, duplicates, unresolved hosts";
    // split the apple tv answer: PTRs first (a browse answer without additionals), then the rest
    const auto full = appleTvPacket();
    std::vector<Record> recs;
    REQUIRE(parseMessage(full, recs), "parses");
    Catalog cat;
    cat.add({recs[0], recs[1]});
    CHECK(cat.receivers().empty() && cat.unresolvedHosts().empty(), "PTR alone: nothing to connect to yet");
    cat.add({recs[2], recs[3], recs[4], recs[5]});
    auto rs = cat.receivers();
    REQUIRE(rs.size() == 1, "SRV + TXT make a receiver");
    CHECK(rs[0].ip.empty() && cat.unresolvedHosts() == std::vector<std::string>{"living-room.local"},
          "without the A record the host is reported as unresolved");
    cat.add({recs[6]});
    cat.add(recs);   // the whole answer again (responders repeat)
    rs = cat.receivers();
    CHECK(rs.size() == 1 && rs[0].ip == "192.168.1.20" && cat.unresolvedHosts().empty(), "A record resolves it; repeats do not duplicate");
    // two receivers sort by name
    const auto two = receiversOf({appleTvPacket(), shairportPacket({"txtvers=1", "tp=UDP", "et=0,1"})});
    REQUIRE(two.size() == 2, "two receivers");
    CHECK(two[0].name == "Kitchen" && two[1].name == "Living Room", "sorted by name");
}

void testClassification() {
    g_test = "classification";
    auto only = [](const std::vector<RaopReceiver>& rs) -> const RaopReceiver* { return rs.size() == 1 ? &rs[0] : nullptr; };
    {
        const auto rs = receiversOf({appleTvPacket("sf=0x4")});
        const auto* r = only(rs);
        CHECK(r && r->airplay2 && r->auth == RaopDeviceInfo::Auth::HapTransient, "mac / homepod (sf=0x4) -> transient pairing");
    }
    {
        // a mac (Mac15,7 seen live) advertises sf=0x204: the 0x200 bit, but no pin dialog
        auto mac = shairportPacket({"txtvers=1", "et=0,3,5", "ft=0x4A7FCA00,0x3C155FDE", "sf=0x204", "am=Mac15,7", "tp=UDP"},
                                   7000, "AABBCCDDEEFF@MacBook Pro");
        const auto rs = receiversOf({mac});
        const auto* r = only(rs);
        CHECK(r && r->airplay2 && r->auth == RaopDeviceInfo::Auth::HapTransient, "mac with sf=0x204 -> transient (model wins over the flag)");
        auto homepod = shairportPacket({"txtvers=1", "et=0,3,5", "ft=0x4A7FCA00,0x3C155FDE", "sf=0x4", "am=AudioAccessory5,1", "tp=UDP"},
                                       7000, "AABBCCDDEE00@Küche");
        const auto hs = receiversOf({homepod});
        CHECK(only(hs) && only(hs)->auth == RaopDeviceInfo::Auth::HapTransient && only(hs)->name == "Küche", "homepod (sf=0x4) -> transient, utf-8 name kept");
    }
    {
        const auto rs = receiversOf({appleTvPacket("sf=0x644", "pw=true")});
        const auto* r = only(rs);
        CHECK(r && r->passwordRequired && r->auth == RaopDeviceInfo::Auth::Password, "pw=true -> Password");
    }
    {
        const auto rs = receiversOf({appleTvPacket("sf=0x84")});
        const auto* r = only(rs);
        CHECK(r && r->auth == RaopDeviceInfo::Auth::Password, "status flag 0x80 (password required) -> Password");
    }
    {
        const auto rs = receiversOf({shairportPacket({"txtvers=1", "ch=2", "cn=0,1", "et=0,1", "sv=false", "da=true", "sr=44100", "ss=16", "pw=false", "vn=3", "tp=UDP", "md=0,1,2", "vs=105.1", "am=ShairportSync", "sf=0x4"})});
        const auto* r = only(rs);
        REQUIRE(r, "one receiver");
        CHECK(r->name == "Kitchen" && r->deviceId == "AA:BB:CC:DD:EE:FF" && r->ip == "10.0.0.7" && r->port() == 5000,
              "classic raop-only announcement: name from the instance, id from its prefix, port 5000");
        CHECK(!r->airplay2 && r->auth == RaopDeviceInfo::Auth::None && r->model == "ShairportSync", "no ap2 feature bits -> airplay 1, plain rtsp");
        CHECK(r->airplayPort == 0 && r->airplayTxt.empty(), "no airplay service");
    }
    {
        const auto rs = receiversOf({shairportPacket({"txtvers=1", "et=0,4", "am=AirPort10,115", "ft=0x445F8A00", "sf=0x4", "tp=UDP"}, 5000, "001122334455@Express")});
        const auto* r = only(rs);
        CHECK(r && r->auth == RaopDeviceInfo::Auth::AuthSetup && !r->airplay2, "airport express (et has 4) -> MFiSAP auth-setup");
    }
    {
        const auto rs = receiversOf({shairportPacket({"txtvers=1", "et=0,1", "ft=0x5A7FFFF7", "sf=0x8", "am=AppleTV3,2"}, 7000, "112233445566@Apple TV 3")});
        const auto* r = only(rs);
        CHECK(r && r->auth == RaopDeviceInfo::Auth::LegacyPin && !r->airplay2, "pre-homekit apple tv with pin required -> LegacyPin");
        const auto rs2 = receiversOf({shairportPacket({"txtvers=1", "et=0,1", "ft=0x5A7FFFF7", "sf=0x4", "am=AppleTV3,2"}, 7000, "112233445566@Apple TV 3")});
        CHECK(only(rs2) && only(rs2)->auth == RaopDeviceInfo::Auth::None, "same without the pin flag -> plain rtsp");
    }
    {
        RaopReceiver r;
        r.features = 1ull << 38;   // unified media control only
        raopClassifyReceiver(r);
        CHECK(r.airplay2 && r.auth == RaopDeviceInfo::Auth::HapTransient, "any single ap2 feature bit is enough");
        r.features = 0;
        r.airplayTxt["et"] = "4";
        raopClassifyReceiver(r);
        CHECK(!r.airplay2 && r.auth == RaopDeviceInfo::Auth::None, "et is only read from the raop txt");
    }
    CHECK(raopParseFeatures("0x4A7FCA00,0x3C155FDE") == 0x3C155FDE4A7FCA00ull, "features low,high");
    CHECK(raopParseFeatures("0x5A7FFFF7") == 0x5A7FFFF7ull && raopParseFeatures("5a7ffff7") == 0x5A7FFFF7ull, "single value, with or without 0x");
    CHECK(raopParseFeatures("0x1, 0x2") == 0x200000001ull, "spaces tolerated");
    CHECK(raopParseFeatures("garbage") == 0 && raopParseFeatures("") == 0 && raopParseFeatures("0x1,zz") == 1, "junk -> 0, junk high half -> low only");
    CHECK(raopParseHexFlags("0x644") == 0x644 && raopParseHexFlags("644") == 0x644 && raopParseHexFlags("x") == 0, "hex flags");
}

void testRobustness() {
    g_test = "robustness";
    const auto full = appleTvPacket();
    int okCount = 0;
    for (size_t cut = 0; cut < full.size(); ++cut) {
        std::vector<Record> recs;
        const std::span<const uint8_t> part(full.data(), cut);
        if (parseMessage(part, recs)) ++okCount;
    }
    CHECK(okCount == 0, "every truncation of a 7-record answer is rejected (counts say 7 records)");
    // a pointer loop
    Pkt loop;
    loop.header(0x8400, 0, 1, 0, 0);
    loop.u8(0xC0); loop.u8(12);   // name = pointer to itself
    loop.rrHead(kTypePtr);
    std::vector<Record> recs;
    CHECK(!parseMessage(loop.b, recs) && recs.empty(), "pointer loop rejected, nothing appended");
    // a pointer past the end
    Pkt fwd;
    fwd.header(0x8400, 0, 1, 0, 0);
    fwd.u8(0xC0); fwd.u8(0xFF);
    CHECK(!parseMessage(fwd.b, recs), "pointer past the packet rejected");
    // an SRV whose rdata is too short, a TXT whose string overruns, an A of the wrong size
    Pkt bad;
    bad.header(0x8400, 0, 1, 0, 0);
    bad.name({"x", "_raop", "_tcp", "local"});
    size_t slot = bad.rrHead(kTypeSrv);
    bad.u16(0); bad.u16(0);
    bad.rrTail(slot);
    CHECK(!parseMessage(bad.b, recs), "short SRV rejected");
    Pkt badTxt;
    badTxt.header(0x8400, 0, 1, 0, 0);
    badTxt.name({"x", "_raop", "_tcp", "local"});
    slot = badTxt.rrHead(kTypeTxt);
    badTxt.u8(200); badTxt.u8('a');
    badTxt.rrTail(slot);
    CHECK(!parseMessage(badTxt.b, recs), "overrunning TXT string rejected");
    Pkt badA;
    badA.header(0x8400, 0, 1, 0, 0);
    badA.name({"h", "local"});
    slot = badA.rrHead(kTypeA);
    badA.a(1, 2, 3, 4); badA.u8(5);
    badA.rrTail(slot);
    CHECK(!parseMessage(badA.b, recs), "5-byte A record rejected");
    // unknown types (AAAA, NSEC) ride along
    Pkt aaaa;
    aaaa.header(0x8400, 0, 2, 0, 0);
    const size_t h = aaaa.name({"h", "local"});
    slot = aaaa.rrHead(28);
    for (int i = 0; i < 16; ++i) aaaa.u8(unsigned(i));
    aaaa.rrTail(slot);
    aaaa.name({}, int(h));
    slot = aaaa.rrHead(kTypeA);
    aaaa.a(9, 9, 9, 9);
    aaaa.rrTail(slot);
    recs.clear();
    CHECK(parseMessage(aaaa.b, recs) && recs.size() == 2 && recs[0].type == 28 && recs[1].ipv4 == "9.9.9.9", "AAAA skipped, A after it still parsed");
    // an empty answer
    Pkt empty;
    empty.header(0x8400, 0, 0, 0, 0);
    recs.clear();
    CHECK(parseMessage(empty.b, recs) && recs.empty(), "header-only response parses to nothing");
    std::vector<uint8_t> runt = {0, 0, 0x84};
    CHECK(!parseMessage(runt, recs) && !isResponse(runt), "runt rejected");
}

// ── optional live round trip: a fake responder on the real multicast socket ──

void liveResponder(std::atomic<bool>* stop, std::atomic<int>* answered) {
    using namespace raop_net;
    const sock_t fd = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (fd == kBadSock) return;
    int one = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&one), sizeof(one));
#ifdef SO_REUSEPORT
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, reinterpret_cast<const char*>(&one), sizeof(one));
#endif
    sockaddr_in local{};
    local.sin_family = AF_INET;
    local.sin_addr.s_addr = htonl(INADDR_ANY);
    local.sin_port = htons(5353);
    if (::bind(fd, reinterpret_cast<const sockaddr*>(&local), sizeof(local)) != 0) { closeSocket(fd); return; }
    ip_mreq mreq{};
    ::inet_pton(AF_INET, "224.0.0.251", &mreq.imr_multiaddr);
    mreq.imr_interface.s_addr = htonl(INADDR_ANY);
    ::setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, reinterpret_cast<const char*>(&mreq), sizeof(mreq));
    setNonBlocking(fd);
    // the answer: the apple tv packet, but named TestBox on 127.0.0.1
    Pkt p;
    p.header(0x8400, 0, 1, 0, 3);
    const size_t svc = p.name({"_raop", "_tcp", "local"});
    size_t slot = p.rrHead(kTypePtr, 4500, 1);
    const size_t inst = p.name({"0011223344FF@TestBox"}, int(svc));
    p.rrTail(slot);
    p.name({}, int(inst));
    slot = p.rrHead(kTypeSrv);
    p.u16(0); p.u16(0); p.u16(7000);
    const size_t host = p.name({"testbox", "local"});
    p.rrTail(slot);
    p.name({}, int(inst));
    slot = p.rrHead(kTypeTxt);
    p.txt({"txtvers=1", "sf=0x644", "ft=0x4A7FCA00,0x3C155FDE", "am=TestBox1,1", "tp=UDP", "et=0,3,5"});
    p.rrTail(slot);
    p.name({}, int(host));
    slot = p.rrHead(kTypeA, 120);
    p.a(127, 0, 0, 1);
    p.rrTail(slot);
    sockaddr_in group{};
    toSockAddr("224.0.0.251", 5353, group);
    uint8_t buf[2048];
    while (!stop->load()) {
        pollfd_t pf{};
        pf.fd = fd;
        pf.events = kPollIn;
        if (pollSockets(&pf, 1, 50) <= 0) continue;
        sockaddr_in from{};
        socklen_t flen = sizeof(from);
        const auto n = ::recvfrom(fd, reinterpret_cast<char*>(buf), buflen_t(sizeof(buf)), 0,
                                  reinterpret_cast<sockaddr*>(&from), &flen);
        if (n <= 12 || isResponse(std::span<const uint8_t>(buf, size_t(n)))) continue;
        if (std::search(buf, buf + n, "_raop", "_raop" + 5) == buf + n) continue;
        // answer both ways: multicast (what a shared 5353 socket hears) and unicast to the asker
        ::sendto(fd, reinterpret_cast<const char*>(p.b.data()), buflen_t(p.b.size()), 0,
                 reinterpret_cast<const sockaddr*>(&group), sizeof(group));
        ::sendto(fd, reinterpret_cast<const char*>(p.b.data()), buflen_t(p.b.size()), 0,
                 reinterpret_cast<const sockaddr*>(&from), sizeof(from));
        ++*answered;
    }
    closeSocket(fd);
}

void testLive() {
    g_test = "live browse (RAOP_MDNS_LIVE_TEST)";
    std::atomic<bool> stop{false};
    std::atomic<int> answered{0};
    std::thread responder(liveResponder, &stop, &answered);
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    std::vector<std::string> log;
    RaopBrowseOptions opt;
    opt.window = std::chrono::milliseconds(1500);
    const auto rs = raopBrowseReceivers(opt, [&](RaopLogLevel, const std::string& l) { log.push_back(l); });
    stop = true;
    responder.join();
    for (const auto& l : log) std::printf("    log: %s\n", l.c_str());
    bool found = false;
    for (const auto& r : rs) {
        std::printf("    saw: %s %s:%u %s auth=%s sf=0x%x\n", r.name.c_str(), r.ip.c_str(), r.port(), r.model.c_str(),
                    authName(r.auth), r.statusFlags);
        if (r.name == "TestBox" && r.ip == "127.0.0.1" && r.port() == 7000 && r.auth == RaopDeviceInfo::Auth::HapPin) found = true;
    }
    CHECK(answered.load() > 0, "the fake responder saw our query");
    CHECK(found, "the browser found TestBox at 127.0.0.1:7000 via the real multicast socket");
}

} // namespace

int main() {
    [[maybe_unused]] const raop_net::WinsockInit winsock;
    std::printf("== raop mdns tests ==\n");
    testQuery();
    testParseAppleTv();
    testCatalogAppleTv();
    testCatalogMerging();
    testClassification();
    testRobustness();
    if (const char* live = std::getenv("RAOP_MDNS_LIVE_TEST"); live && *live) testLive();
    else std::printf("  (live multicast round trip skipped; set RAOP_MDNS_LIVE_TEST=1)\n");
    std::printf("%s: %d/%d checks passed\n", g_failures == 0 ? "ALL PASS" : "FAILURES", g_checks - g_failures, g_checks);
    return g_failures == 0 ? 0 : 1;
}
