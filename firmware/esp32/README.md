# bt-classic on the ESP32

bt-classic running on an original ESP32 with the chip's own Bluetooth controller, through esp-radio. It does what the PC `discoverable` example does: discoverable as `bt-classic`, pairs Just Works, serves the Android Auto (RFCOMM 8) and HSP headset (RFCOMM 6) records, and echoes RFCOMM data.

Checked on an ESP32-DevKitC (ESP32-D0WD-V3) with an Android phone: it pairs with a P-256 key, encrypts, connects the headset profile, and Android Auto opens channel 8.

## Build and flash

`rust-toolchain.toml` pins the Xtensa toolchain `esp-1.100.0`. Install it under that name, beside any other: `espup install --name esp-1.100.0 --toolchain-version 1.100.0.0 --targets esp32`.

```sh
cd firmware/esp32
cargo run --release        # builds, flashes with espflash and opens the monitor
```

The first log line after boot is the version, which `build.rs` takes from `version.json` and git (Nerdbank.GitVersioning). The ESP-IDF app descriptor carries the same version.

## Keep interrupt latency low

esp-radio runs the controller in dual mode with its `bredr` feature and `Config::with_bredr_max_connections` (BLE-only is the default). BR/EDR links do not survive long interrupt latency. esp-log writes each log line to the UART with interrupts disabled, about 10 ms per line at 115200 baud. Log lines while a link comes up make the link time out (HCI reason 0x08). For that reason `.cargo/config.toml` sets `ESP_LOG = "warn"`.
