# iloader for Android (native)

Jetpack Compose + miuix UI (`app/`) on top of the Rust core (`../core`) through
a UniFFI bridge (`bridge/`). See `../docs/android-native.md` for the design.

## Building

Needs a JDK 21, the Android SDK with NDK `28.2.13676358` (`local.properties`
or `ANDROID_HOME`), Rust with the `aarch64-linux-android`,
`armv7-linux-androideabi` and `x86_64-linux-android` targets, and `cargo` on
`PATH` (or in `$CARGO_HOME/bin`).

```sh
cd android
./gradlew :app:assembleDebug
```

Gradle does everything, no cargo-ndk needed:

1. `buildRustLibs<Variant>` runs `cargo build -p iloader-bridge --target <triple>`
   per ABI with the NDK clang as linker (debug variant: Cargo dev profile with
   debug info stripped, release variant: `--release`) and copies
   `libiloader_bridge.so` into the APK's `jniLibs`.
2. `generateBindings<Variant>` runs the `uniffi-bindgen` binary of the bridge
   crate in library mode on that `.so` and adds the generated Kotlin
   (`io.github.souitouiop.iloader.bridge`) to the app's sources. The bindings
   are generated at build time and not checked in.

Options (Gradle properties):

- `-PrustAbis=arm64-v8a` builds only the listed ABIs (comma separated,
  default `arm64-v8a,armeabi-v7a,x86_64`); much faster for local runs.
- `-PfakeCore=true` runs the UI against `FakeCore` (no Rust, no USB) via
  `BuildConfig.USE_FAKE_CORE`.

## Layout

- `bridge/` Rust crate `iloader-bridge` (cdylib), UniFFI proc macros. Flat
  records/enums, `suspend` functions, `CoreListener` and `BridgeSecretStore`
  foreign traits, `AppError` as `BridgeException.App(kind, detail)`.
- `app/.../core/RealCore.kt` the `IloaderCore` implementation over the bridge.
- `app/.../platform/KeystoreSecretStore.kt` AES-GCM, key in Android Keystore,
  ciphertexts in `files/secrets.json`.
- `app/.../platform/UsbHost.kt` `UsbManager` broadcasts, permission, usbmux
  interface setup, hands the descriptor to `attachUsbDevice`.

Not verified without an iPhone: USB attach, pairing, sideloading.

## Android TLS (0.1.4)

The 0.1.3 native verifier failed inside its JVM callback on real Android hardware. Android builds now use a checksum-pinned reqwest 0.13.5 source patch with Mozilla WebPKI root set 1.0.9 plus explicitly supplied roots. This applies to Anisette, Apple authentication and developer HTTP requests. It retains normal certificate chain, time, hostname and handshake signature verification. It does not use Android user-installed CAs or Android's live revocation lookup; the root set must be kept current. No invalid-cert bypass or credential relay is introduced. WebSocket TLS uses the existing WebPKI transport. The patch is prepared automatically by Gradle (requires Python 3.12+) or manually using `python3 android/prepare_tls.py`. Generated Cargo config and local lock modifications are for Android builds only; `python3 android/prepare_tls.py --restore` restores the registry lock and removes the generated config. The native Android verifier initialization and Kotlin AAR are removed. Live device HTTPS and Apple login remain to be tested.
