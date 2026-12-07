# TorOnion

TorOnion is a serverless, peer-to-peer anonymous messaging application for Android written in Kotlin and Jetpack Compose. Peers connect directly over embedded Tor v3 Onion Services (`.onion`) with no central relay servers, accounts, phone numbers, or cloud push infrastructure. Local data is stored inside a SQLCipher AES-256 database keyed with Argon2id, and messages are end-to-end encrypted using `Noise_XX` and Signal's Double Ratchet algorithm.

## Architecture

Application code lives under `app/src/main/java/com/sakarya/toronion/`:

- `crypto/` — Pure-JVM BouncyCastle (`bcprov-jdk18on:1.87`) primitives (`CryptoPrimitives.kt`), 3-message `Noise_XX_25519_ChaChaPoly_SHA256` mutual-authentication handshake (`NoiseHandshake.kt`), Signal Double Ratchet with skipped-key handling (`DoubleRatchet.kt`), and session persistence (`E2EESessionManager.kt`).
- `tor/` — Embedded Tor foreground service (`TorManagerService.kt`), synchronous/event-driven Control Port client with strict Tor v3 `ADD_ONION` validation and rate-limited `SIGNAL NEWNYM` (`TorControlClient.kt`), custom RFC 1928/1929 SOCKS5 client with `ATYP=0x03`, `IsolateSOCKSAuth`, and Tor v3 `ExtendedErrors` (`TorSocks5Client.kt`), plus the `TOV1|` P2P wire codec (`P2PWireProtocol.kt`) and TCP/SOCKS5 transport (`TorP2PTransport.kt`).
- `queue/` — Store-and-Forward delivery worker (`MessageQueueManager.kt`) and exponential backoff scheduler (`BackoffCalculator.kt`) with cached encrypted envelopes and automatic descriptor recovery.
- `data/local/` — Argon2id 256-bit key derivation (`KeyDerivationManager.kt`), SQLCipher Room database with non-destructive migrations `v1 -> v4` (`AppDatabase.kt`, `VaultEntities.kt`, `VaultDaos.kt`), and vault lifecycle management (`VaultRepository.kt`, `VaultStore.kt`).
- `ui/` — Jetpack Compose Material 3 screens (`VaultAuthScreen.kt`, `MainShellScreen.kt`, `ChatsScreen.kt`, `ChatScreen.kt`, `QueueScreen.kt`, `DashboardScreen.kt`), ViewModels (`MessengerViewModel.kt`, `Month2ViewModel.kt`), and custom light theme/vector icons (`ui/theme/`).

## Current Status (Month 3 Complete)

- End-to-end encrypted messaging via `Noise_XX` + Double Ratchet persisted in SQLCipher (`onion_vault.db`, schema v4).
- `TOV1|` pipe-delimited wire protocol (`HS1`, `HS2`, `HS3`, `HS_OK`, `MSG`, `ACK`, `ERR`) with 64 KB frame cap and UUID-based `ACK` idempotency.
- Offline Store-and-Forward pending queue with exponential backoff (`5s -> 120s`, `MAX_RETRIES = 20`) and encrypted envelope caching.
- Custom RFC 1928/1929 `TorSocks5Client` supporting Tor `SocksPort auto ExtendedErrors` (`0xF0–0xF7`), per-attempt circuit isolation, and rate-limited `SIGNAL NEWNYM` descriptor refresh.
- Local encrypted Display Name, local Contact Rename, Safety Number / ratchet counter dialog, toggleable Crypto Inspector, and live Delivery Queue monitor.
- 50/50 unit and loopback TCP integration tests passing.

## Build and Test

```bash
# Build debug APK
./gradlew assembleDebug

# Run unit and loopback P2P integration tests
./gradlew testDebugUnitTest
```

Requires JDK 17+ and Android SDK (`compileSdk = 37`, `minSdk = 26`).
