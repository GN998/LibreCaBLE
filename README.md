# LibreCaBLE

![Android 14+](https://img.shields.io/badge/Android-14%2B%20(API%2034%2B)-3DDC84?logo=android&logoColor=white)
![License: GPLv3](https://img.shields.io/badge/License-GPLv3-blue.svg)
![Vibe Coded](https://img.shields.io/badge/LLM-Vibe_Coded-orange)

A lightweight, standalone FIDO2 hybrid transport (CTAP 2.3 §11.5 / PXP v1.0, historically `caBLE v2`) passkey bridge for Android 14+ (API 34+). Works on **both stock Android devices and custom ROMs**—with **no Google Play Services required**—as an **Authenticator** (scan QR) or a **Client Platform** (display QR).

#### Download:
[![Add to Obtainium](https://img.shields.io/badge/Add_to-Obtainium-6438B5?style=for-the-badge&logo=android&logoColor=white)](https://apps.obtainium.imranr.dev/redirect?r=obtainium%3A%2F%2Fadd%2Fhttps%3A%2F%2Fgithub.com%2FGN998%2FLibreCaBLE)
[![GitHub Releases](https://img.shields.io/github/v/release/GN998/LibreCaBLE?style=for-the-badge&logo=github&logoColor=white&label=GitHub%20Releases&color=2ea44f)](https://github.com/GN998/LibreCaBLE/releases/latest)

<p align="center">
  <img src="docs/demo.webp" width="19%" alt="LibreCaBLE Demo" />
  <img src="docs/librecable-main.png" width="19%" alt="Main Screen" />
  <img src="docs/librecable-authenticator.png" width="19%" alt="Authenticator Connecting" />
  <img src="docs/librecable-authenticator-y.png" width="19%" alt="Authenticator Completed" />
  <img src="docs/librecable-client-qr.png" width="19%" alt="Client QR Code" />
</p>

## Features

* **Authenticator Mode (Scan QR)**: Handles `FIDO:/` `VIEW` intents, advertises `0xFFF9` BLE proximity EIDs, and forwards CTAP2 requests to Android `CredentialManager` with privileged `origin` and `clientDataHash` binding.
* **Client Platform Mode (Display QR)**: Implements `CredentialProviderService` to display digit-encoded `FIDO:/` QR codes, scan `0xFFF9` BLE adverts, verify callers (`privileged_apps.json` for browsers; `android:apk-key-hash` + HTTPS Digital Asset Links for native apps), and assemble WebAuthn responses (SPKI for EC2 P-256/P-384/P-521, Ed25519, RSA, and ML-DSA-44/65/87; `credProps`; `prf`).
* **Dual Transport & Crypto**: Supports direct BLE L2CAP CoC (requires BLE Extended Advertising) and the WebSocket tunnel service (`0`, `256–65535`; Client also resolves `1`), with concurrent channel preparation on Authenticator and automatic L2CAP-to-WebSocket fallback on Client. Uses `Noise_KNpsk0_P256_AESGCM_SHA256` and a zero-dependency canonical CTAP2 CBOR codec.

## Installation & Usage

1. **Install**: Download the signed APK from **GitHub Releases** (requires **Android 14+** with Bluetooth enabled; grant Nearby Devices permissions when prompted).
2. **Authenticator Mode (Scan QR)**:
   * Your local `CredentialManager` provider must permit `CREDENTIAL_MANAGER_SET_ORIGIN` for LibreCaBLE:
     * **[Bitwarden](https://github.com/bitwarden/android)**: Confirm the local trust prompt during authentication.
     * **[Authnkey](https://github.com/mimi89999/Authnkey)**: Works out of the box (no `prf` support yet).
     * **[Monica](https://github.com/Monica-Pass/Monica)**: Works out of the box.
     * **[Keyguard](https://github.com/AChep/keyguard-app)**: Works out of the box.
     * **[KeePassDX](https://github.com/Kunzisoft/KeePassDX)**: It's in the works.
     * **Other providers**: Must officially allowlist LibreCaBLE or support local user trust; for open-source providers, you can add this entry and rebuild:
       * **Package**: `io.github.gn998.librecable` (legacy `v1.8.4`: `com.dev.fido.bridge`)
       * **SHA-256**: `86:44:E2:17:76:07:C7:5C:BC:B7:E3:DE:0E:AB:3E:BB:E6:3B:0B:59:56:BC:1C:A0:DB:EC:53:3E:49:31:1F:E1`
   * Use a QR scanner that dispatches `VIEW` intents for `FIDO:/` URIs (e.g., [Binary Eye](https://github.com/markusfisch/BinaryEye)).
3. **Client Platform Mode (Display QR)**:
   * Tap **Enable Client Provider** on the main screen (or via **⋮ > Enable Client Provider**) to enable **LibreCaBLE** in *Settings > Passwords & passkeys*.
   * Select **Scan QR code** under **LibreCaBLE** in the system Passkey prompt and scan it with your authenticator device.
4. **Extended Domain Settings** (Authenticator Mode):
   * Tap **Extended Domain Settings** on the main screen (or via **⋮ > Extended Domain Settings**).
   * Try `0` (Google) first; if unreachable, tap **Delete** to restore the default or enter a custom ID (`256–65535`).

## Feature Support

> ✅ Supported · ❌ Not implemented · — Not applicable

| Feature | Authenticator | Client | Notes |
| :--- | :---: | :---: | :--- |
| QR-Initiated (`FIDO:/` URI) | ✅ | ✅ | Stateless PXP v1.0 / CTAP 2.3 (`KNpsk0`) |
| BLE (`0xFFF9`) & L2CAP CoC | ✅ | ✅ | L2CAP CoC requires BLE Extended Advertising (Bluetooth 5.0+) |
| Tunnel Service (WebSockets) | ✅ | ✅ | `encodedTunnelServerDomain`: `0`, `256–65535` (Client: also `1`) |
| Privileged Caller & Origin | ✅ | ✅ | Auth: `CREDENTIAL_MANAGER_SET_ORIGIN`; Client: `privileged_apps.json`, `android:apk-key-hash` + `assetlinks.json` |
| `MakeCredential` & `GetAssertion` | ✅ | ✅ | Discoverable (`rk`) & non-discoverable; Auth intercepts silent pre-flight (`up=false`) |
| Post-Handshake & `GetInfo` (`0x04`) | ✅ | ✅ | Auth serves post-handshake `GetInfo` + `0x04` (`hybrid`/`internal`/`nfc`/`usb`); Client consumes post-handshake `GetInfo` |
| Built-in UV (`uv` / `alwaysUv`) | ✅ | ✅ | Auth: via Android `CredentialManager` (`uv` + `alwaysUv`); Client: negotiates peer `uv` (no `clientPin` / `pinUvAuthProtocols`) |
| Attestation (`none` / `indirect` / `direct`) | ✅ | ✅ | Auth maps `attestationFormatsPreference` (`["none"]` -> `"none"`, else `"direct"`); Client strips to `fmt: "none"`, `attStmt: {}` when preference is `"none"` (preserves 16-byte AAGUID) |
| Public Key Formats (SPKI) | — | ✅ | EC2 (`P-256`/`P-384`/`P-521`), Ed25519, RSA, ML-DSA-44/65/87 (RFC 9881) |
| `prf` Extension | ✅ | ✅ | Hybrid `prf` on the wire (not `hmac-secret`); Auth bridges via `prfAlreadyHashed` and ignores empty `{}` probes |
| `Selection` (`0x0B`) | ✅ | — | `authenticatorSelection` (satisfied by QR scan) |
| `credProps` Extension | — | ✅ | Client-only WebAuthn extension (reports `rk`) |
| State-Assisted (`NKpsk0`) & NFC PXP | ❌ | ❌ | No persistent `linking information` or NFC APDU (`SELECT` / `PUT DATA`) invocation; `update` (`0x02`) validated & ignored |
| Large Blobs (`largeBlob` / `0x0C`) | ❌ | ❌ | No `largeBlob`, `largeBlobKey`, or `authenticatorLargeBlobs` |
| Enterprise Attestation (`enterprise` / `ep`) | ❌ | ❌ | Requires vendor/MDM policy; Auth rejects `enterpriseAttestation` |

## Troubleshooting

<details>
<summary>Common issues & expected behaviors</summary>

* **Provider rejects authentication (`SecurityException` / Operation Denied)**: Your local provider has not allowlisted `io.github.gn998.librecable` (or your self-signed SHA-256 fingerprint) for `CREDENTIAL_MANAGER_SET_ORIGIN`.
* **Cannot screenshot Client QR code**: Expected; `ClientQrPromptActivity` sets `FLAG_SECURE` to protect the ephemeral `FIDO:/` secret.
* **Falls back to WebSocket instead of BLE L2CAP**: Either device lacks BLE Extended Advertising, or L2CAP connection failed / exceeded 2.0 s.
* **Timeouts**: 60 s handshake timeout (Authenticator), 90 s ceremony timeout (Client).
* **Missing in same-device tests**: Expected; `BridgeCredentialProviderService` ignores requests from its own package to prevent self-looping.

</details>

## Security, Privacy & Build Provenance

* **Privacy Policy**: Stateless processing with no accounts or telemetry; see [PRIVACY.md](PRIVACY.md).
* **Trusted Releases**: Official APKs (`v1.5.2+`) are built via GitHub Actions and locked as GitHub Immutable Releases.
* **Disclaimer**: Experimental Proof of Concept without formal security audits. The built-in default tunnel service is provided "as-is" on a best-effort basis with no availability guarantee and may be rate-limited or discontinued at any time. Not affiliated with, endorsed by, or sponsored by the FIDO Alliance, Google, or the microG Project.

## License & Acknowledgments

Licensed under [GPLv3](LICENSE). See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for third-party licenses.

* **[microG GmsCore](https://github.com/microg/GmsCore/)**: Portions of the hybrid Noise/QR utilities are adapted from microG GmsCore ([Apache 2.0](https://github.com/microg/GmsCore/blob/master/LICENSE)); see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for details.
* **[Authnkey](https://github.com/mimi89999/Authnkey) ([@mimi89999](https://github.com/mimi89999))**: Early architectural discussion ([Issue #57](https://github.com/mimi89999/Authnkey/issues/57)).
* **[FIDO Alliance](https://fidoalliance.org/) & [W3C](https://www.w3.org/TR/webauthn-3/)**: CTAP 2.3, PXP, and WebAuthn specifications. 
* github & linuxdo