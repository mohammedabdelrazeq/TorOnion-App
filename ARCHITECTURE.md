# TorOnion — Decentralized Zero-Knowledge P2P Anonymous Android Messenger

## 1. Project Vision & Core Philosophy

**TorOnion** (`com.sakarya.toronion`) is a Computer Engineering graduation project implementing a fully decentralized, zero-knowledge, peer-to-peer (P2P) anonymous messaging application for Android (Kotlin + Jetpack Compose).

### Strict Serverless Rules (Non-Negotiable)
1. **Zero Central Infrastructure:** NEVER integrate or suggest Firebase, central relay servers, cloud databases, hosted REST APIs, WebSocket hubs, or push notification services (FCM / HMS).
2. **Direct Peer-to-Peer Overlay:** All peer discovery, addressing, and transport happen directly over **Tor v3 Onion Services** (`.onion` addresses) hosted on-device via an embedded Tor daemon.
3. **Zero-Knowledge Local Storage:** All local messages, peer identities, keys, and metadata are encrypted at rest using **Room + SQLCipher (AES-256)** with keys derived from the user passphrase via **Argon2id**. Plaintext secrets must never be written to disk, logs, or Android cloud backups.
4. **Metadata Minimization:** No phone numbers, emails, accounts, or IP-address exposure. Identity is purely cryptographic (Tor v3 Ed25519 onion identity + future Noise/Double Ratchet identity keys).

---

## 2. Four-Month Development Roadmap

| Phase | Status | Scope & Tasks |
| :--- | :--- | :--- |
| **Month 1** | Completed | Literature review, comparative analysis of open-source systems (Ricochet, Briar/Bramble, Session), and P2P Zero-Knowledge system architecture design. |
| **Month 2** | **CURRENT TARGET** | **Task 3.1:** Embedded Tor Daemon integration on Android (`tor-android` + `jtorctl`), Control Port connection, dynamic Tor v3 Onion Service creation (`ADD_ONION`), and basic SOCKS5 P2P transport.<br>**Task 4.1:** Local database encryption-at-rest using Room + SQLCipher with 256-bit key derivation via Argon2id.<br>**Demo UI:** Month 2 test/demo dashboard screens & ViewModels to verify Tor bootstrap, `.onion` hosting, SOCKS5 connectivity, and encrypted vault operations. |
| **Month 3** | Planned (DO NOT IMPLEMENT YET) | **Task 5.1:** End-to-End Encryption (E2EE) using the Noise Protocol Framework + Double Ratchet.<br>**Tasks 6.1 & 6.2:** Asynchronous Store-and-Forward messaging with a `PENDING` queue and Exponential Backoff background worker. |
| **Month 4** | Planned (DO NOT IMPLEMENT YET) | **Task 7.1:** Tor Vanguards & Cell Padding testing.<br>**Task 7.2:** Performance and traffic-analysis resistance benchmarks, plus final graduation project report. |

---

## 3. Month 2 Architecture & Package Structure

All application code resides under `app/src/main/java/com/sakarya/toronion/`:

```text
com.sakarya.toronion/
├── tor/          # Task 3.1: Embedded Tor Foreground Service, Control Port client (jtorctl),
│                 #           dynamic v3 ADD_ONION management, and basic SOCKS5 P2P transport
├── data/
│   └── local/    # Task 4.1: Argon2id 256-bit KDF, SQLCipher-backed Room Database,
│                 #           Entities, DAOs, and VaultRepository
├── ui/           # Month 2 Demo Dashboard screens, Compose UI components, ViewModels,
│   └── theme/    #           and Material 3 theme definitions
└── MainActivity.kt
```

### Key Month 2 Technical Stack
- **Language & UI:** Kotlin, Jetpack Compose (Material 3), Kotlin Coroutines, Lifecycle ViewModel Compose
- **Embedded Tor (Task 3.1):** `info.guardianproject:tor-android` + `info.guardianproject:jtorctl` (resolved from Guardian Project Maven repository)
- **Encrypted Persistence (Task 4.1):** AndroidX Room (`room-runtime`, `room-ktx`, KSP `room-compiler`) + SQLCipher for Android (`net.zetetic:sqlcipher-android`) + `androidx.sqlite:sqlite-ktx`
- **Key Derivation (Task 4.1):** Argon2id (256-bit key derivation) via BouncyCastle (`org.bouncycastle:bcprov-jdk18on`) for pure-JVM cross-ABI reliability without NDK/16KB-page-size conflicts

---

## 4. Scope Guardrails for Contributors & Assistants

- Stay strictly within **Month 2 (Tasks 3.1 & 4.1)** until Month 2 is complete and verified.
- Do **not** scaffold or implement Noise Protocol, Double Ratchet, Store-and-Forward queues/workers, or Tor Vanguards during Month 2.
- Never introduce cloud SDKs, analytics, crash reporters, or non-Tor network calls.
