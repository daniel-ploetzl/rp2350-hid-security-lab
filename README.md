# RP2350 HID Security Lab

Embedded security research firmware for the Raspberry Pi Pico 2 and Pico 2 W. The firmware gates USB keyboard and mouse output on host authentication. Successful authentication authorises HID output for the current USB connection.

## 🔨 Engineering

The board exposes a composite USB device with keyboard, mouse and mass storage interfaces. A FAT volume held in RAM carries the authentication challenge and response. A Linux process exchanges these records through ordinary file operations under the user's account. The agent records the board’s verdict in the local user journal. Host authentication requires USB and access to the mounted volume.

A cooperative firmware loop services TinyUSB, advances the host authentication state machine and schedules input. Both the stored input sequence and simulated activity depend on the same authorisation decision. Disconnecting clears the session before the board issues another challenge. [Firmware main loop](src/main.c)

## 🔒 Security

- **Host authentication and authorisation.** The host proves possession of its private key by signing a fresh board challenge with ECDSA on P-256 and SHA-256. The firmware authenticates that proof against the host public key registered on the device. A valid proof authorises HID output for that USB connection. Disconnecting revokes that authorisation. [Authentication verifier](src/pairing.c)

- **Firmware and configuration integrity.** The secure build signs and encrypts the firmware image for a board provisioned with matching OTP keys. Configuration records use AES-GCM. At startup the firmware imports key shares from OTP and locks the source pages against further reads. Development images embed a test key and omit the production OTP policy. Physical extraction resistance is not established for that profile. [Protected storage](src/secure_store.c)

- **Trust boundary.** A copied host private key grants the same authority as the original. Once the firmware releases keyboard reports, the receiving host or a USB capture device can observe the keystrokes.

## 🔬 Verification

The host harness compiles the firmware verifier with the Pico SDK's Mbed TLS sources. It substitutes deterministic board identity, randomness and USB connection state to exercise valid signatures, incorrect keys, altered challenges and replay after reconnect. CI also builds the secure image for both boards and checks that UF2 payloads stay below the reserved configuration sectors.

Set `PICO_SDK_PATH` to a Pico SDK checkout with its submodules. With Bash, a host C compiler and OpenSSL development files installed, run the suite from the repository root.

```bash
bash tests/run_tests.sh
```

For key backup, build profiles and hardware verification, see the [design and hardware guide](EXPLAINED.md).
