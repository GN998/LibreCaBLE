# LibreCaBLE

![Android 14+](https://img.shields.io/badge/Android-14%2B%20(API%2034%2B)-3DDC84?logo=android&logoColor=white)
![License: GPLv3](https://img.shields.io/badge/License-GPLv3-blue.svg)
![GMS-Free](https://img.shields.io/badge/GMS-Free-brightgreen)
![Vibe Coded](https://img.shields.io/badge/LLM-Vibe_Coded-orange)

A lightweight, standalone FIDO2 hybrid transport (`caBLE v2` / CTAP 2.3 §11.5) and Proximity Exchange Protocol (PXP) passkey bridge for Android 14+ (API 34+). Built with zero Google Play Services dependencies, it works on **both standard Android devices and GMS-free custom ROMs** as either an **Authenticator** (scanning another device's QR code) or a **Client Platform** (displaying a QR code for another device to scan).

<p align="center">
  <img src="docs/demo.webp" width="320" alt="LibreCaBLE Demo" />
</p>

## Features

* **Authenticator Mode (Scan QR)**: Handles `FIDO:/` URIs via `VIEW` intents, advertises `0xFFF9` BLE proximity EIDs, and forwards CTAP2 requests to Android's `CredentialManager` with privileged `origin` and `clientDataHash` binding.
* **Client Platform Mode (Display QR)**: Implements `CredentialProviderService` to generate digit-encoded `FIDO:/` QR codes, scan `0xFFF9` BLE advertisements, bind caller origins (verifying browsers via `privileged_apps.json` and deriving `android:apk-key-hash` for native apps), and assemble WebAuthn responses (`COSE_Key` to SPKI, `credProps`, and `prf`).
* **Transport & Protocol**:
  * **Dual Transport**: Direct BLE L2CAP Connection-oriented Channels (CoC, requires BLE 5.0 Extended Advertising) and WebSocket relay tunnels—Authenticator prepares both channels concurrently and locks onto the first authenticated handshake, while Client tries L2CAP first with automatic WebSocket fallback. Supports tunnel domain IDs `0` and `256–65535` (Client Mode also resolves `1`).
  * **Cryptography & Codec**: `Noise_KNpsk0_P256_AESGCM_SHA256` handshakes, zero-dependency CTAP2 canonical CBOR codec (`MakeCredential`, `GetAssertion`, `GetInfo`, `Selection`), and WebAuthn `prf` extension support.

## Requirements & Usage

1. **System**: Android 14+ (API 34+) with Bluetooth enabled. Grant Nearby Devices (Bluetooth) permissions when prompted.
2. **Authenticator Mode (Scan a PC/Device QR Code)**:
   * Your local `CredentialManager` provider must trust LibreCaBLE to permit `CREDENTIAL_MANAGER_SET_ORIGIN`:
     * **[Authnkey](https://github.com/mimi89999/Authnkey)**: Works out of the box (does not currently support `prf`).
     * **[Bitwarden](https://github.com/bitwarden/android)**: Confirm the local trust prompt shown during authentication.
     * **Other providers**: Require official provider allowlisting, or adding the following entry to an open-source provider's allowlist and compiling/self-signing it:
       * **Package Name**: `com.dev.fido.bridge`
       * **SHA-256 Fingerprint**: `86:44:E2:17:76:07:C7:5C:BC:B7:E3:DE:0E:AB:3E:BB:E6:3B:0B:59:56:BC:1C:A0:DB:EC:53:3E:49:31:1F:E1`
   * Use a QR scanner app that dispatches `VIEW` intents for `FIDO:/` URIs (such as [Binary Eye](https://github.com/markusfisch/BinaryEye)).
3. **Client Platform Mode (Sign in on This Device)**:
   * Enable **LibreCaBLE** in Android *Settings > Passwords & passkeys* (or via **⋮ > Enable Client Provider**).
   * Select **Scan QR code** (under **LibreCaBLE**) in the system Passkey prompt and scan it with your authenticator device.
4. **Tunnel Domain Settings** (Authenticator Mode, **⋮ > Extended Domain Settings**):
   * Try setting `0` (Google) first.
   * If unreachable, restore the default (tap **Delete**) or specify a custom ID (`256–65535`).

## Feature Support

> ✅ Supported · ❌ Not implemented · — Not applicable

| Feature | Authenticator | Client | Notes |
| :--- | :---: | :---: | :--- |
| QR-Initiated (`FIDO:/` URI) | ✅ | ✅ | Stateless PXP v1.0 / CTAP 2.3 (`KNpsk0`) |
| BLE (`0xFFF9`) & L2CAP CoC | ✅ | ✅ | L2CAP CoC requires BLE Extended Advertising |
| Tunnel Service (WebSockets) | ✅ | ✅ | `encodedTunnelServerDomain` (`0`, `256–65535`; Client: also `1`) |
| Privileged Caller & Origin | ✅ | ✅ | `CREDENTIAL_MANAGER_SET_ORIGIN`, `privileged_apps.json`, `android:apk-key-hash` |
| `MakeCredential` & `GetAssertion` | ✅ | ✅ | `rk` & non-`rk`; Auth handles `pre-flight` (`up=false`) |
| Post-Handshake & `GetInfo` (`0x04`) | ✅ | ✅ | Post-handshake `authenticatorGetInfo` + `0x04` |
| Built-in UV (`uv` / `alwaysUv`) | ✅ | ✅ | Via Android `CredentialManager` (no `clientPin`) |
| Attestation (`none` / `indirect` / `direct`) | ✅ | ✅ | Direct pass-through; Client strips `attStmt` on `"none"` |
| `prf` Extension | ✅ | ✅ | `eval` / `evalByCredential` (native hybrid `prf`) |
| `Selection` (`0x0B`) | ✅ | — | `authenticatorSelection` (satisfied by QR scan) |
| `credProps` Extension | — | ✅ | Client-only WebAuthn extension (reports `rk`) |
| State-Assisted (`NKpsk0`) & NFC PXP | ❌ | ❌ | No persistent `linking information` or NDEF URI |
| Large Blobs (`largeBlob` / `0x0C`) | ❌ | ❌ | No `largeBlob`, `largeBlobKey`, or `authenticatorLargeBlobs` |
| Enterprise Attestation (`enterprise` / `ep`) | ❌ | ❌ | Requires vendor/MDM policy; Auth rejects `enterpriseAttestation` |

## License & Acknowledgments

Licensed under the [GNU General Public License v3.0 (GPLv3)](LICENSE).

* **[microG GmsCore](https://github.com/microg/GmsCore/)**: Protocol logic inspired by microG GmsCore ([Apache 2.0](https://github.com/microg/GmsCore/blob/master/LICENSE)).
* **[FIDO Alliance](https://fidoalliance.org/) & [W3C](https://www.w3.org/TR/webauthn-3/)**: CTAP 2.3, PXP, and WebAuthn specifications.
* **[Bitwarden](https://github.com/bitwarden/android)**: Open-source Android `CredentialManager` provider with privileged allowlist support.
* **[Authnkey](https://github.com/mimi89999/Authnkey)**: Referenced `privileged_apps.json` browser allowlist for Client Platform origin verification ([MIT License](https://github.com/mimi89999/Authnkey/blob/main/LICENSE)).
* **[Cloudflare](https://www.cloudflare.com/)**: WebSocket tunnel relay infrastructure.
* github & linuxdo

## Security & Build Provenance

* **Trusted Releases**: Starting from `v1.5.2`, official APKs are built via GitHub Actions and locked via GitHub Immutable Releases.
* **Disclaimer**: LibreCaBLE is an experimental Proof of Concept without formal security audits. It is **not affiliated with, endorsed by, or sponsored by** the FIDO Alliance, Google, Bitwarden, Authnkey, Cloudflare, or the microG Project.