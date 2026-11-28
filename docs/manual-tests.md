# Manual tests

CI checks the stack against rootcanal and Bumble. These checks need a real controller and a real phone, so a person runs them before a release, and after changes to pairing, L2CAP, SDP, RFCOMM or `firmware/esp32`.

## ESP32 firmware with an Android phone

1. Flash `firmware/esp32` (`cargo run --release` there) and keep the monitor open.
1. Check that the first log line is `bt-classic-esp32 <version>`, and that the version matches `git log` (a new commit raises the number after `0.1.`).
1. On the phone, open Bluetooth settings and pair with `bt-classic`.
1. Expect on the monitor: a connection, `Paired` with a P-256 link key, then `RFCOMM channel 6 opened` (the headset profile). No `ASSERT` or panic.
1. Open Android Auto's wireless setup on the phone: expect `RFCOMM channel 8 opened`.
1. Turn the phone's Bluetooth off and on. It reconnects on the bond, without pairing again.
1. Forget `bt-classic` on the phone afterwards. The firmware keeps link keys in RAM, so a reset forgets the bond on its side.

## ESP32 as an HCI UART controller

With ESP-IDF's HCI UART example on an ESP32, wired as the README describes:

1. `cargo run --example host-h4 -- serial:PORT` brings the controller up and prints its address.
1. `cargo run --example discoverable -- serial:PORT --quiet --keys target/keys.txt`, then pair the phone with `bt-classic`: same expectations as above.
