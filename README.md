# ShieldDNS — Native C + Kotlin Android Ad-Blocker

Zero-root, privacy-first, system-wide local VPN ad & tracker blocker for Android.

## Architecture & Language Choice

- **Core Filtering & DNS Packet Engine (`C11`, NDK/CMake):**
  - `app/src/main/cpp/blocklist_engine.c` — Arena-backed FNV-1a open-addressing domain table with exact label-boundary parent walking (supports Hosts, Plain Domain, AdBlock `||domain^`, and Allowlist `@@||domain^` rules; allowlist always overrides blocklist).
  - `app/src/main/cpp/dns_packet.c` — Bounds-checked RFC 1035 DNS parser (with compression-pointer loop DoS protection) and sinkhole builder (`0.0.0.0` / `::` / `NODATA` / `NXDOMAIN`).
  - `app/src/main/cpp/jni_bridge.c` — Thread-safe `pthread_rwlock_t` JNI bridge so blocklist reloads never stall or crash live packet threads.
  - **Benchmarked on Android (ARM64):** 100,000 rules loaded in **~119 ms**, **~955,000 subdomain lookups/sec**, **4.00 MB RAM**.
- **Android App & UI (`Kotlin` + `Jetpack Compose` + `Material 3`):**
  - Zero-root `VpnService` handling IPv4 + IPv6 DNS (`UDP/53`) with strict public-DNS trap routes (`8.8.8.8`, `1.1.1.1`, `9.9.9.9`, etc.) and optional DoT (`TCP/853`) bypass blocking.
  - Encrypted **DNS-over-HTTPS (RFC 8484)** upstream forwarding (AdGuard DNS, Quad9, Cloudflare, Control D) with protected sockets (`VpnService.protect`) and UDP fallback.
  - Per-app VPN bypass list (ideal for UPI/banking apps), Quick Settings tile, auto-start on boot, on-device live query log with one-tap Allow/Block, and multi-source remote blocklist sync (OISD Big, AdGuard DNS Filter, HaGeZi Multi Pro, StevenBlack, 1Hosts Lite).

## Honest Limitations

ShieldDNS blocks ads, pop-ups, trackers, analytics, OEM telemetry, and mobile game ad SDKs across all apps and browsers. It **cannot** remove same-server in-app video/feed ads inside official **YouTube, Instagram, and Facebook** apps (those come from the same server/stream as real content over pinned HTTPS). For those platforms, pair ShieldDNS with **Brave** or **Firefox + uBlock Origin** web shortcuts (*Add to Home Screen*).

## How to Build the APK

### Option 1: GitHub Actions (No PC required!)
1. Push this `ShieldDNS/` folder to a new GitHub repository.
2. Open the **Actions** tab → **Build ShieldDNS APK** → download `ShieldDNS-debug-apk` once finished and install it on your phone.

### Option 2: Android Studio (PC)
1. Open `/ShieldDNS` in Android Studio (Meerkat/Ladybug or newer).
2. Let Gradle sync (ensure NDK `27.0.12077973` & CMake `3.22.1` are installed in SDK Manager).
3. Build → **Build APK(s)** or run directly on a connected Android device.

## Run Native Engine Tests Locally (Termux / Linux / macOS)

```bash
clang -std=c11 -O3 -Wall -Wextra -Werror \
  app/src/main/cpp/blocklist_engine.c \
  app/src/main/cpp/dns_packet.c \
  native-engine/tests/test_engine.c \
  -o native-engine/tests/test_engine && ./native-engine/tests/test_engine
```
