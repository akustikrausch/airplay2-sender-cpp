// SPDX-License-Identifier: Apache-2.0
#pragma once
//
// raop_auth.h -- how a receiver wants to be authenticated.
// ----------------------------------------------------------------------------
// the bundled browser (raop_mdns.h) derives it from a receiver's mdns txt
// record, see raopClassifyReceiver(); a caller with its own discovery does
// the same mapping and passes the resolved host to RaopSender::start().

#include <cstdint>

namespace fxchain {

struct RaopDeviceInfo {
    enum class Auth : uint8_t {
        None,          // open receiver: plain rtsp, no auth at all
        Password,      // rtsp digest auth (pw=true), reactive on a 401
        AuthSetup,     // MFiSAP one-shot POST (airport express gen 2), reply ignored
        LegacyPin,     // pre-homekit "fruit" srp-2048 pin (not implemented, fails fast)
        HapTransient,  // hap transient pairing, fixed pin 3939 (homepod / macos)
        HapPin,        // hap on-screen 4-digit pin (apple tv 4+); stored creds skip it
    };
};

} // namespace fxchain
