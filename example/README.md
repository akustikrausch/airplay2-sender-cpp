# airplay_send

the cli demo: find a receiver, pair, set up, stream a wav or a tone, ctrl-c to
stop. built by default (`-DAIRPLAY_BUILD_EXAMPLE=ON`) as `airplay_send`.

    airplay_send --list [--browse-ms N]
    airplay_send <receiver-name | receiver-ip> [file.wav] [--atv | --mac | --ap1]
                 [--port N] [--name TEXT] [--volume 0..100]
                 [--creds FILE] [--strict] [--quiet] [--browse-ms N]

- `--list`: browse the lan (mdns) and print every receiver that answers, with
  the pairing mode its flags imply.
- a receiver **name** on the command line is looked up the same way (exact
  match first, then a unique substring, case-insensitive) and brings its ip,
  port and pairing mode along. an **ip** needs the mode: `--atv` (the default,
  apple tv with the on-screen pin), `--mac` / `--homepod` (transient), `--ap1`
  (plain rtsp). `--port` and a mode flag override what the browse said.
- the pin is asked once; the credentials are saved to
  `airplay_creds_<device-id or ip>.json` (`--creds` picks another file).
- the wav must be 16-bit pcm, mono or stereo, any sample rate (the sender
  resamples to 44.1 kHz): `ffmpeg -i in.mp3 -ac 2 -ar 44100 -c:a pcm_s16le out.wav`.
- `--strict`: fail closed on a bad receiver proof / signature.
- exit code 0 after a clean stop (ctrl-c), 1 when the session failed or the
  receiver ended it, 2 on a usage error (also: a name that matched nothing or
  several receivers, both cases print what answered).

what it shows: `raopBrowseReceivers()` + `RaopLoop` + `RaopSender` + a producer
thread feeding the ring, exactly the split a real player uses. read
`airplay_send.cpp` as the integration example; the README's "using the
library" is the short form.
