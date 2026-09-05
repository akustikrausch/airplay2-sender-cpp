// SPDX-License-Identifier: Apache-2.0
#pragma once
//
// raop_mdns.h -- find airplay receivers on the lan (dns-sd over multicast dns).
// ----------------------------------------------------------------------------
// an airplay receiver announces two services: `_raop._tcp` (the rtsp/audio
// side, instance "<id>@<name>") and, on an airplay 2 device, `_airplay._tcp`
// (instance "<name>"). both carry a txt record with the flags the sender
// needs to pick its pairing path. this browser sends the two PTR questions
// to 224.0.0.251:5353 (rfc 6762 / 6763), folds the PTR / SRV / TXT / A
// answers into one RaopReceiver per device and derives the auth method from
// the flags.
//
// no dependencies (no avahi, no bonjour sdk): it is its own small dns codec
// on one udp socket. the codec, the catalog and the classification are pure
// (the tests feed them packets); only raopBrowseReceivers() touches a socket,
// and it blocks for the browse window, so a gui calls it on a worker thread.

#include "raop_auth.h"
#include "raop_log.h"

#include <chrono>
#include <cstdint>
#include <map>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace fxchain {

struct RaopReceiver {
    std::string name;             // friendly name ("Living Room")
    std::string deviceId;         // "9C:20:A6:D3:B2:E1" (airplay txt deviceid, else the raop instance prefix)
    std::string host;             // the receiver's dns-sd host name ("living-room.local")
    std::string ip;               // ipv4 dotted quad; "" if no A record arrived (start() with `host` then)
    uint16_t    raopPort = 0;     // _raop._tcp SRV port
    uint16_t    airplayPort = 0;  // _airplay._tcp SRV port
    std::string model;            // am= / model=
    uint64_t    features = 0;     // ft= / features=, all 64 bits
    uint32_t    statusFlags = 0;  // sf= / flags=
    bool        passwordRequired = false;   // pw=true
    std::map<std::string, std::string> raopTxt, airplayTxt;   // lowercase keys

    // derived by raopClassifyReceiver():
    bool                 airplay2 = false;
    RaopDeviceInfo::Auth auth = RaopDeviceInfo::Auth::None;

    // the port RaopSender::start() connects to: the rtsp port from _raop._tcp
    // (both eras), or the _airplay._tcp port when only that was announced.
    uint16_t port() const { return raopPort ? raopPort : airplayPort; }
};

// derive airplay2 + auth from the txt flags. the rule of thumb the sender was
// verified with: an apple tv advertises status flag 0x200 (one-time pairing
// required) and wants the on-screen pin (HapPin); a mac (model Mac*/iMac*,
// which advertises 0x200 too but never shows a pin) and a homepod pair
// transiently (HapTransient); pw=true is rtsp digest (Password); an
// airplay-1 receiver announcing encryption type 4 (`et=..,4`) wants the
// MFiSAP auth-setup (AuthSetup); a pre-homekit receiver that requires a pin
// is LegacyPin; everything else is plain rtsp (None). a wrong guess is not
// fatal: the sender's own fallbacks (470 -> pin, 403 -> transient) correct it.
void raopClassifyReceiver(RaopReceiver& r);

// "0x4A7FCA00,0x3C155FDE" (low,high) / "0x5A7FFFF7" / bare hex -> 64 bits.
uint64_t raopParseFeatures(const std::string& txtValue);
// "0x644" / "644" -> 0x644; 0 on anything else.
uint32_t raopParseHexFlags(const std::string& txtValue);

// ── the dns-sd codec + catalog: pure, exposed for tests and for a host
//    that brings its own multicast socket ──────────────────────────────
namespace raop_mdns {

constexpr uint16_t kTypeA = 1, kTypePtr = 12, kTypeTxt = 16, kTypeSrv = 33;
constexpr const char* kRaopService    = "_raop._tcp.local";
constexpr const char* kAirplayService = "_airplay._tcp.local";

struct Record {
    std::vector<std::string> labels;        // owner name, original case
    std::string name;                       // owner name joined with '.', lowercase
    uint16_t    type = 0;
    uint32_t    ttl  = 0;
    std::vector<std::string> targetLabels;  // PTR / SRV target, original case
    std::string target;                     // joined, lowercase
    uint16_t    port = 0;                   // SRV
    std::string ipv4;                       // A
    std::map<std::string, std::string> txt; // TXT, lowercase keys ("key" alone -> "")
};

using Question = std::pair<std::string, uint16_t>;   // name, type

// a standard query (class IN). unicastResponse sets the QU bit so responders
// may answer straight to our source port instead of multicasting.
std::vector<uint8_t> buildQuery(const std::vector<Question>& questions, bool unicastResponse);
// the QR bit: true for a response, false for a query (or a runt).
bool isResponse(std::span<const uint8_t> msg);
// every answer / authority / additional RR of a message. false on a
// malformed packet (nothing is appended then).
bool parseMessage(std::span<const uint8_t> msg, std::vector<Record>& out);

// folds records from any number of packets into receivers.
class Catalog {
public:
    void add(const std::vector<Record>& records);
    // one classified entry per receiver seen so far, sorted by name.
    std::vector<RaopReceiver> receivers() const;
    // host names of announced services without an A record yet (ask for them).
    std::vector<std::string> unresolvedHosts() const;

private:
    struct Service {
        std::string display;    // the instance label, original case
        std::string target;     // SRV target, lowercase
        uint16_t    port = 0;
        bool        haveSrv = false;
        std::map<std::string, std::string> txt;
    };
    std::map<std::string, Service>     raop_;      // lowercase instance name -> service
    std::map<std::string, Service>     airplay_;
    std::map<std::string, std::string> hosts_;     // lowercase host -> ipv4
};

} // namespace raop_mdns

struct RaopBrowseOptions {
    std::chrono::milliseconds window{2000};   // how long to listen for answers
    std::string interfaceIp;                  // local ipv4 to browse on (default: the os picks)
};

// browse the lan for airplay receivers. blocks for the window.
std::vector<RaopReceiver> raopBrowseReceivers(const RaopBrowseOptions& options = {},
                                              const RaopLogSink& log = {});

} // namespace fxchain
