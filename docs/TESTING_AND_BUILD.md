# Testing & Build Guide

## Automated Test Commands
```powershell
# Kotlin journal + Android unit tests
cd apps\mobile\android
.\gradlew.bat :journal:test :app:testDebugUnitTest

# Flutter static analysis & widget tests
cd apps\mobile
flutter analyze
flutter test

# Go backend tests
cd backend
go test -v ./...

# PowerShell startup script dry-run (no server launch)
.\backend\start-direct-relay.ps1 -NoStartServer
```

## Build Commands
```powershell
# Debug APK
cd apps\mobile
flutter build apk --debug

# Release APK (uses local apps\mobile\android\key.properties + release.keystore; never committed)
cd apps\mobile
flutter build apk --release
```

## Verified Results Summary
- **Kotlin `:journal:test`:** **17/17 passed** (includes `zeroize_charArrayClearsAndHandlesNull`, AEAD tamper/replay/reorder/truncation/fuzz, vault header roundtrip, shred, production Argon2id smoke test).
- **Kotlin `:app:testDebugUnitTest`:** **14/14 passed** (includes 3-password flow, critical/policy wipe failure masking & retry, peer-key SHA-256 mismatch rejection, no-self-fallback encryption, `ensureVerifiedPeerKey` errors, full reset, bundle wipe, rotation wipe, failed-attempt counter).
- **Flutter `flutter analyze`:** **No issues found.**
- **Flutter `flutter test`:** **3/3 passed** (single password field on unlock, Layer A/B visible UI parity & zero forbidden strings, no messages reappearing after lock with late async results).
- **Go `go test -v ./...`:** **All 4 packages passed** (`chat.secure/backend`, `internal/api`, `internal/ratelimit`, `internal/store`).
- **PowerShell `start-direct-relay.ps1`:** **0 syntax errors**; tested with mock ADB scripts covering daemon start stderr, daemon already running, no device, authorized device (`adb reverse`), missing ADB, and nonzero ADB failure.

## Not Tested On Device
Interactive on-device testing (installing on Android 12+, live Wi-Fi chat between two phones, visual launcher icon inspection, `FLAG_SECURE` verification) was not executed in this automated run because the attached USB device was `unauthorized`.

## Manual Android Verification Checklist
1. Install APK on Android 12+ (`minSdk 31`).
2. Create vault with distinct Passwords A, B, and C.
3. Lock app and confirm **exactly one** passphrase field is shown.
4. Unlock with Password B → confirm decoy chats appear with identical UI to Layer A.
5. Lock and unlock with Password A → confirm Layer A is still intact.
6. Lock and unlock with Password C → confirm Layer B opens and Password A no longer unlocks Layer A.
7. Run `backend\start-direct-relay.ps1` and verify two phones on the same Wi-Fi exchange encrypted messages.
