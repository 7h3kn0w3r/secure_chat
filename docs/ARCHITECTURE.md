# Architecture

## High-Level System Architecture

```mermaid
flowchart TB
    subgraph UI["Flutter UI Layer (Dart)"]
        US["UnlockScreen\n(Setup or Single Passphrase)"]
        CS["ChatScreen\n(Unified Layer A / B UI)"]
    end

    subgraph Bridge["Android MethodChannel"]
        MA["MainActivity\n(FLAG_SECURE + chat.secure.messenger/native)"]
        MB["MessengerBridgeImpl\n(ensureVerifiedPeerKey + Routing)"]
    end

    subgraph Core["Kotlin Security Core"]
        DV["DualVaultEngine\n(3 Passwords / 2 Layers)"]
        SP["SignalProtocolAdapter\n(X25519 + HKDF + AES-256-GCM)"]
        DT["DirectTransport\n(HTTP/HTTPS Client)"]
    end

    subgraph Storage["Local Storage (:journal)"]
        VH["VaultHeader\n(vault.bin, 1 MiB)"]
        J0["AeadJournal\n(journal_0.bin - Layer A)"]
        J1["AeadJournal\n(journal_1.bin - Layer B)"]
        CP["CryptoPrimitives"]
    end

    subgraph Relay["Go Backend (backend/)"]
        API["HTTP API Handler\n(/api/v1/prekeys, /peers, /messages, /health)"]
        MEM["MemoryStore\n(Ciphertext Only)"]
    end

    US --> MA
    CS --> MA
    MA --> MB
    MB --> DV
    MB --> SP
    MB --> DT
    DV --> VH
    DV --> J0
    DV --> J1
    DV --> CP
    SP --> CP
    DT -- "HTTP JSON (Direct LAN)" --> API
    API --> MEM
```

## Flutter-to-Kotlin Communication
All cross-boundary calls traverse a single `MethodChannel` named `chat.secure.messenger/native` registered in `MainActivity.configureFlutterEngine()`. Dart never accesses keys, files, sockets, or raw ciphertexts—only display strings, booleans, and public fingerprints.

`MainActivity.onCreate()` sets `WindowManager.LayoutParams.FLAG_SECURE` to prevent OS screenshots, screen recording, and task-switcher previews.

## Messaging Data Flow

```mermaid
sequenceDiagram
    participant UI as ChatScreen (Dart)
    participant MB as MessengerBridgeImpl
    participant SP as SignalProtocolAdapter
    participant DT as DirectTransport
    participant RL as Go Relay
    participant J as AeadJournal

    UI->>MB: sendMessage(recipientFp, text)
    alt recipient != self and key not cached
        MB->>DT: GET /api/v1/prekeys?identity=<fp>
        DT->>RL: HTTP GET
        RL-->>DT: {identity_key}
        MB->>SP: registerPeerPublicKey(fp, pkBytes)
        Note over SP: Rejects if SHA-256(pkBytes) != fp
    end
    MB->>SP: encryptMessage(targetFp, plaintext)
    Note over SP: Refuses if peer key missing (no self fallback)
    MB->>J: appendRecord(RecordType.DATA, recordJson)
    MB->>DT: POST /api/v1/messages (ephemeralPub || ciphertext)
    DT->>RL: HTTP POST -> 202 Accepted
    MB-->>UI: SendResult(success, relayed, errorClass)
```

## Vault Lifecycle & Password A/B/C Paths

```mermaid
flowchart TD
    S["UnlockScreen\n(Single password field)"] --> V["VaultHeader.tryUnlock()\nCheck Slot 0 & Slot 1"]
    V -- "Slot 0 (Password A)" --> A["Open journal_0.bin (Layer A)\nReset failed counter = 0"]
    V -- "Slot 1 (Password B)" --> B["Open journal_1.bin (Layer B)\nLayer A untouched\nReset failed counter = 0"]
    V -- "NoMatch" --> C["tryUnlockCriticalSlot()\nCheck Slot 2 (offset 1536)"]
    C -- "Slot 2 (Password C)" --> W["shredSlotOnlyLocked(0)\nOverwrite Slot 0 + Bundle 0 + journal_0.bin"]
    W -- "Success" --> BC["Open journal_1.bin (Layer B)\nReset failed counter = 0"]
    W -- "Failure" --> F["Return Failed('Invalid passphrase')"]
    C -- "NoMatch" --> P["handleWrongPasswordAttempt()"]
    P -- "attempts >= threshold" --> PW["Retryable shredSlotOnlyLocked(0)"]
    P -- "attempts < threshold" --> F
    PW --> F
```
