// SPDX-License-Identifier: Apache-2.0
//
// airplay_send -- stream a wav file (or a test tone) to an AirPlay receiver.
// what you clone, build and run to prove the sender on your own hardware
// (Apple TV, HomePod, a Mac, or an AirPlay-1 receiver such as shairport-sync).
//
//   airplay_send --list [--browse-ms N]
//   airplay_send <receiver-name | receiver-ip> [file.wav] [--atv | --mac | --ap1]
//                [--port N] [--name TEXT] [--volume 0..100]
//                [--creds FILE] [--strict] [--quiet] [--browse-ms N]
//
//   --list  browse the lan (mdns) and print every receiver that answers.
//           a receiver can then be named instead of addressed: its ip, port
//           and pairing mode come from the browse. an ip needs the mode:
//   --atv   apple tv: hap pairing with the on-screen pin (the default). the
//           long-term credentials are saved next to the binary, so the pin
//           is only asked once per receiver.
//   --mac   mac / homepod: hap transient pairing, fixed pin 3939, no ui.
//   --ap1   airplay 1: plain rtsp, no pairing (shairport-sync, apple tv 3).
//   --strict fail closed when the receiver's proof / signature is wrong.
//
// exit code: 0 after ctrl-c, 1 when the session failed or the receiver ended
// it, 2 on a usage error (or a name that matched nothing / several).
//
// the audio goes through the same lock-free ring a real player feeds from
// its audio thread: a producer thread keeps it topped up, the sender pulls
// 352-frame packets out of it on the loop thread. no file = a 440 Hz tone.

#include "raop_loop.h"
#include "raop_mdns.h"
#include "raop_sender.h"
#include "ring_buffer.h"

#include <atomic>
#include <chrono>
#include <cmath>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <iterator>
#include <span>
#include <string>
#include <thread>
#include <vector>

using namespace fxchain;

namespace {

std::atomic<bool> g_interrupted{false};
void onSignal(int) { g_interrupted.store(true); }

std::string readFile(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return {};
    return std::string((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}

bool writeFile(const std::string& path, const std::string& data) {
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f) return false;
    f << data;
    return bool(f);
}

std::string lower(std::string s) {
    for (char& c : s) if (c >= 'A' && c <= 'Z') c = char(c + 32);
    return s;
}

bool isIpv4Literal(const std::string& s) {
    int parts = 0;
    size_t start = 0;
    for (;;) {
        const size_t dot = s.find('.', start);
        const std::string part = s.substr(start, dot == std::string::npos ? std::string::npos : dot - start);
        if (part.empty() || part.size() > 3) return false;
        for (const char c : part) if (c < '0' || c > '9') return false;
        if (std::atoi(part.c_str()) > 255) return false;
        ++parts;
        if (dot == std::string::npos) break;
        start = dot + 1;
    }
    return parts == 4;
}

// a 16-bit pcm wav (mono or stereo, any rate) -> interleaved stereo s16.
bool loadWav(const std::string& path, std::vector<int16_t>& out, uint32_t& rate, std::string& err) {
    const std::string buf = readFile(path);
    if (buf.size() < 12 || buf.compare(0, 4, "RIFF") != 0 || buf.compare(8, 4, "WAVE") != 0) {
        err = "not a RIFF/WAVE file";
        return false;
    }
    auto rd16 = [&](size_t o) { uint16_t v; std::memcpy(&v, buf.data() + o, 2); return v; };
    auto rd32 = [&](size_t o) { uint32_t v; std::memcpy(&v, buf.data() + o, 4); return v; };
    uint16_t format = 0, channels = 0, bits = 0;
    uint32_t sampleRate = 0;
    size_t dataOff = 0, dataLen = 0;
    for (size_t p = 12; p + 8 <= buf.size();) {
        const size_t body = p + 8;
        const uint32_t size = rd32(p + 4);
        if (buf.compare(p, 4, "fmt ") == 0 && body + 16 <= buf.size()) {
            format = rd16(body); channels = rd16(body + 2);
            sampleRate = rd32(body + 4); bits = rd16(body + 14);
        } else if (buf.compare(p, 4, "data") == 0) {
            dataOff = body;
            dataLen = std::min<size_t>(size, buf.size() - body);
        }
        p = body + size + (size & 1);   // chunks are word-aligned
    }
    if (format != 1 || bits != 16 || channels < 1 || channels > 2 || sampleRate == 0 || dataOff == 0) {
        err = "need 16-bit pcm, mono or stereo. convert with\n"
              "  ffmpeg -i in.mp3 -ac 2 -ar 44100 -c:a pcm_s16le out.wav";
        return false;
    }
    const size_t n = dataLen / 2;
    out.clear();
    out.reserve(channels == 2 ? n : n * 2);
    for (size_t i = 0; i < n; ++i) {
        int16_t s;
        std::memcpy(&s, buf.data() + dataOff + i * 2, 2);
        out.push_back(s);
        if (channels == 1) out.push_back(s);
    }
    rate = sampleRate;
    return true;
}

void makeTone(std::vector<int16_t>& out, uint32_t& rate) {
    rate = 44100;
    const uint32_t seconds = 10;
    out.resize(size_t(rate) * seconds * 2);
    const double w = 2.0 * 3.14159265358979323846 * 440.0 / rate;
    for (uint32_t i = 0; i < rate * seconds; ++i) {
        const auto v = int16_t(8000.0 * std::sin(w * i));
        out[i * 2] = v;
        out[i * 2 + 1] = v;
    }
}

const char* modeText(RaopDeviceInfo::Auth auth, bool airplay2) {
    using Auth = RaopDeviceInfo::Auth;
    switch (auth) {
    case Auth::HapPin:       return "airplay 2, on-screen pin";
    case Auth::HapTransient: return "airplay 2, transient";
    case Auth::Password:     return airplay2 ? "airplay 2, password" : "airplay 1, password";
    case Auth::AuthSetup:    return "airplay 1, mfisap auth-setup";
    case Auth::LegacyPin:    return "airplay 1, legacy pin (not supported)";
    case Auth::None:         return airplay2 ? "airplay 2" : "airplay 1";
    }
    return "?";
}

void printReceivers(const std::vector<RaopReceiver>& rs) {
    for (const auto& r : rs) {
        std::printf("  %-28s %-21s %-18s %-28s sf=0x%x%s\n", r.name.c_str(),
                    (r.ip.empty() ? r.host : r.ip + ":" + std::to_string(r.port())).c_str(),
                    r.model.empty() ? "-" : r.model.c_str(), modeText(r.auth, r.airplay2), r.statusFlags,
                    r.passwordRequired ? " pw" : "");
    }
}

void usage() {
    std::fprintf(stderr,
        "usage: airplay_send --list [--browse-ms N]\n"
        "       airplay_send <receiver-name | receiver-ip> [file.wav] [--atv | --mac | --ap1]\n"
        "                    [--port N] [--name TEXT] [--volume 0..100]\n"
        "                    [--creds FILE] [--strict] [--quiet] [--browse-ms N]\n"
        "  --list finds receivers on the lan; a receiver named on the command line is\n"
        "  looked up the same way and brings its ip, port and pairing mode along.\n"
        "  an ip needs the mode: --atv (default, apple tv pin), --mac (transient), --ap1.\n"
        "  no file -> a 440 Hz test tone. default port 7000.\n");
}

} // namespace

int main(int argc, char** argv) {
    std::string target, wav, name = "airplay-send", credsPath;
    uint16_t port = 0;
    double volume = 50.0;
    bool strict = false, quiet = false, list = false, modeGiven = false;
    int browseMs = 2000;
    auto auth = RaopDeviceInfo::Auth::HapPin;
    bool airplay2 = true;

    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        auto next = [&](const char* what) -> const char* {
            if (i + 1 >= argc) { std::fprintf(stderr, "%s needs a value\n", what); std::exit(2); }
            return argv[++i];
        };
        if      (a == "--list")   list = true;
        else if (a == "--atv")    { auth = RaopDeviceInfo::Auth::HapPin;       airplay2 = true;  modeGiven = true; }
        else if (a == "--mac" || a == "--homepod") { auth = RaopDeviceInfo::Auth::HapTransient; airplay2 = true; modeGiven = true; }
        else if (a == "--ap1")    { auth = RaopDeviceInfo::Auth::None;         airplay2 = false; modeGiven = true; }
        else if (a == "--port")   port = uint16_t(std::atoi(next("--port")));
        else if (a == "--name")   name = next("--name");
        else if (a == "--volume") volume = std::atof(next("--volume"));
        else if (a == "--creds")  credsPath = next("--creds");
        else if (a == "--browse-ms") browseMs = std::atoi(next("--browse-ms"));
        else if (a == "--strict") strict = true;
        else if (a == "--quiet")  quiet = true;
        else if (a == "--help" || a == "-h") { usage(); return 0; }
        else if (!a.empty() && a[0] == '-') { std::fprintf(stderr, "unknown option %s\n", a.c_str()); usage(); return 2; }
        else if (target.empty()) target = a;
        else if (wav.empty())    wav = a;
        else { usage(); return 2; }
    }
    if (browseMs < 200) browseMs = 200;

    RaopLogSink log;
    if (!quiet) {
        log = [](RaopLogLevel level, const std::string& line) {
            std::fprintf(stderr, "[%s] %s\n", level == RaopLogLevel::Warn ? "warn" : "info", line.c_str());
        };
    }

    if (list) {
        RaopBrowseOptions opt;
        opt.window = std::chrono::milliseconds(browseMs);
        std::printf("browsing the lan for %d ms...\n", browseMs);
        const auto rs = raopBrowseReceivers(opt, log);
        if (rs.empty()) { std::printf("no airplay receivers answered.\n"); return 1; }
        std::printf("%zu receiver(s):\n", rs.size());
        printReceivers(rs);
        return 0;
    }
    if (target.empty()) { usage(); return 2; }

    // a name instead of an ip: browse and pick, bringing ip / port / mode along
    std::string host = target, credsKey = target, deviceId = target;
    if (!isIpv4Literal(target)) {
        RaopBrowseOptions opt;
        opt.window = std::chrono::milliseconds(browseMs);
        std::printf("looking for \"%s\" on the lan (%d ms)...\n", target.c_str(), browseMs);
        const auto rs = raopBrowseReceivers(opt, log);
        std::vector<const RaopReceiver*> exact, partial;
        for (const auto& r : rs) {
            if (lower(r.name) == lower(target)) exact.push_back(&r);
            else if (lower(r.name).find(lower(target)) != std::string::npos) partial.push_back(&r);
        }
        const auto& hits = exact.empty() ? partial : exact;
        if (hits.empty()) {
            std::fprintf(stderr, "no receiver named \"%s\" answered. what did:\n", target.c_str());
            printReceivers(rs);
            return 2;
        }
        if (hits.size() > 1) {
            std::fprintf(stderr, "\"%s\" matches several receivers, be more specific:\n", target.c_str());
            std::vector<RaopReceiver> shown;
            for (const auto* h : hits) shown.push_back(*h);
            printReceivers(shown);
            return 2;
        }
        const RaopReceiver& r = *hits[0];
        host = r.ip.empty() ? r.host : r.ip;
        if (port == 0) port = r.port();
        if (!modeGiven) { auth = r.auth; airplay2 = r.airplay2; }
        deviceId = r.deviceId.empty() ? r.host : r.deviceId;
        credsKey = deviceId;
        for (char& c : credsKey) if (c == ':' || c == '/' || c == '\\' || c == ' ') c = '-';
        std::printf("receiver: %s  %s:%u  %s  (%s)  sf=0x%x\n", r.name.c_str(), host.c_str(), port,
                    r.model.empty() ? "-" : r.model.c_str(), modeText(auth, airplay2), r.statusFlags);
        if (auth == RaopDeviceInfo::Auth::LegacyPin) {
            std::fprintf(stderr, "this receiver wants the pre-homekit pin pairing, which is not implemented.\n");
            return 1;
        }
    }
    if (port == 0) port = 7000;
    if (credsPath.empty()) credsPath = "airplay_creds_" + credsKey + ".json";

    std::vector<int16_t> samples;
    uint32_t rate = 44100;
    if (!wav.empty()) {
        std::string err;
        if (!loadWav(wav, samples, rate, err)) {
            std::fprintf(stderr, "%s: %s\n", wav.c_str(), err.c_str());
            return 2;
        }
    } else {
        makeTone(samples, rate);
    }
    std::printf("audio: %zu frames @ %u Hz stereo (%.1f s)%s\n",
                samples.size() / 2, rate, double(samples.size() / 2) / rate,
                wav.empty() ? ", test tone" : "");

    std::signal(SIGINT, onSignal);
#ifdef SIGTERM
    std::signal(SIGTERM, onSignal);
#endif

    RaopLoop loop;
    RingBuffer<int16_t> ring(1u << 19);   // ~6 s of stereo at 44.1 kHz
    std::atomic<bool> done{false};
    int exitCode = 0;

    RaopSender* senderPtr = nullptr;
    RaopEvents events;
    events.launched = [&](bool ok, const std::string& err) {
        if (ok) { std::printf(">> streaming, ctrl-c to stop\n"); return; }
        std::fprintf(stderr, ">> launch failed: %s\n", err.c_str());
        if (err.find("Timed out") != std::string::npos)   // a SETUP stall = our udp ports are unreachable
            std::fprintf(stderr,
                ">> hint: the receiver must reach this machine's udp ports (timing + control).\n"
                ">>       on windows allow inbound udp for airplay_send in the firewall; in a vm\n"
                ">>       use bridged networking, not nat.\n");
        exitCode = 1;
        done = true;
    };
    events.closed = [&] {
        // only fires when the session ended without us asking (our own stop()
        // is silent), so it is a failure as far as the exit code is concerned
        if (!done) std::printf(">> session closed by the receiver\n");
        exitCode = 1;
        done = true;
    };
    events.pinRequired = [&](const std::string& device) {
        std::printf(">> %s is showing a pin. type the 4 digits and press enter: ", device.c_str());
        std::fflush(stdout);
        std::string line, pin;
        std::getline(std::cin, line);
        for (const char c : line) if (c >= '0' && c <= '9') pin += c;
        if (senderPtr) senderPtr->submitPin(pin);
    };
    events.credentialsObtained = [&](const std::string&, const std::string& json) {
        if (writeFile(credsPath, json))
            std::printf(">> credentials saved to %s (the next run skips the pin)\n", credsPath.c_str());
        else
            std::fprintf(stderr, ">> could not write %s\n", credsPath.c_str());
    };

    RaopSender sender(loop, std::move(events), std::move(log));
    senderPtr = &sender;
    sender.setInputFormat(rate);
    sender.attachRing(&ring);
    sender.setVolume(volume);
    sender.setStrictReceiverAuth(strict);
    RaopIdentity identity;
    identity.name = "airplay-send";
    sender.setIdentity(identity);
    sender.setNowPlaying("airplay-send", "airplay2-sender-cpp", wav.empty() ? "test tone" : wav);
    sender.setAuth(auth, airplay2, deviceId, readFile(credsPath), std::string());

    // producer: keep the ring topped up, looping the audio, like a player's
    // audio callback would.
    std::thread producer([&] {
        size_t pos = 0;
        std::vector<int16_t> chunk(4096);
        while (!done.load()) {
            if (ring.availableWrite() >= chunk.size()) {
                for (auto& x : chunk) { x = samples[pos]; if (++pos >= samples.size()) pos = 0; }
                ring.tryPush(std::span<const int16_t>(chunk.data(), chunk.size()));
            } else {
                std::this_thread::sleep_for(std::chrono::milliseconds(2));
            }
        }
    });

    std::printf("connecting to %s:%u (%s, %s)...\n", host.c_str(), port, name.c_str(), modeText(auth, airplay2));
    sender.start(host, port, name);

    while (!done.load() && !g_interrupted.load()) loop.pump(sender);

    if (g_interrupted.load()) std::printf("\n>> stopping\n");
    sender.stop();   // TEARDOWN, flushed before the socket closes
    done = true;
    producer.join();
    return exitCode;
}
