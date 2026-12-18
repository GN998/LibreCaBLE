# Privacy Policy for LibreCaBLE

**Effective Date:** December 18, 2026

LibreCaBLE is an open-source, stateless FIDO2 (CTAP 2.3 / PXP v1.0) cross-device passkey bridge for Android. This Privacy Policy explains how the application handles data on your device and over the network.

---

## 1. Core Principles

* **No Accounts or Tracking:** LibreCaBLE requires no account registration and contains no analytics, telemetry, crash-reporting SDKs, or advertising libraries.
* **Stateless Operation:** LibreCaBLE operates strictly in stateless QR-initiated mode. It does not store passkeys, private keys, relying party histories, or persistent device-linking records.
* **No Cloud Backup:** Android cloud/device backup is disabled (`allowBackup="false"`).
* **Open Source:** Both the Android client and the developer-operated default relay implementation are open source and publicly auditable:
  * **Android App Repository:** [LibreCaBLE](https://github.com/GN998/LibreCaBLE)
  * **Relay Server Repository:** [cf-cable](https://github.com/GN998/cf-cable)

---

## 2. Data Handled on Your Device

### 2.1 Local Storage

LibreCaBLE stores only one optional preference in private app storage (`SharedPreferences`):

* **Custom Extended Domain ID:** Saved only if you explicitly configure a custom tunnel server domain ID in **Extended Domain Settings**. You can delete it at any time via **Extended Domain Settings -> Delete**, by clearing app storage in Android Settings, or by uninstalling the app.

No credentials, cryptographic keys, QR secrets, or authentication logs are persisted to disk.

### 2.2 Ephemeral In-Memory Processing

During an active QR-initiated ceremony, LibreCaBLE transiently processes standard WebAuthn/CTAP2 parameters in device memory (RAM) solely to bridge the two communicating devices and local system credential APIs (`CredentialManager` in Authenticator mode, or the calling app/browser via `CredentialProviderService` in Client mode):

* **Ceremony Parameters:** Relying Party Identifier (`rpId`) and Relying Party name (`rp.name`), serialized client data (`clientDataJSON`—containing the challenge, origin, and, for native Android apps in Client mode, the calling app's package name and APK signing certificate hash) and its SHA-256 digest (`clientDataHash`), credential descriptors, PRF extension inputs/outputs, authenticator data (`authenticatorData`), user handles (`userHandle` / `user.id`), assertion signatures, and—during credential creation—user account names (`user.name`, `user.displayName`), credential public keys, and attestation objects (`attestationObject`).
* **Ephemeral Lifecycle:** Ephemeral cryptographic keys and ceremony payloads exist only in RAM for the duration of an active session (enforcing a 60-second handshake timeout in Authenticator mode and a 90-second session timeout in Client mode). When a ceremony completes, times out, or is dismissed, the session is torn down and its in-memory state is released rather than persisted to disk.

---

## 3. Network Communications & Relay Responsibility Boundaries

Depending on device capabilities and your configuration, a ceremony uses one of the following paths:

### 3.1 Direct Device-to-Device Connection (BLE L2CAP CoC)

When both devices support BLE Extended Advertising and establish a direct Bluetooth LE L2CAP Connection-oriented Channel (CoC), all Noise handshake messages and CTAP2 frames travel directly between the two devices over Bluetooth. Note that when a scanned QR code advertises both BLE L2CAP and WebSocket support, Authenticator mode pre-allocates an idle standby WebSocket tunnel prior to BLE advertising to obtain a fallback `routingId`, and immediately closes that unused socket once the Noise handshake succeeds over BLE L2CAP.

### 3.2 Developer-Operated Default Relay

When a WebSocket tunnel is used in official developer-distributed builds under the built-in default configuration (without overriding Extended Domain Settings; note that third-party source builds compiled without a custom `TUNNEL_ID` fall back to domain ID `0`, Google's `cable.ua5v.com`):

* **End-to-End Encryption (E2EE):** All PXP/CTAP2 payloads are encrypted on your device using the Noise protocol `Noise_KNpsk0_P256_AESGCM_SHA256` (`KNpsk0` handshake pattern with P-256 ECDH, AES-256-GCM, and SHA-256) before transmission. The tunnel server (relay) only forwards opaque binary ciphertext frames along with ephemeral tunnel and routing identifiers (`tunnelId` and `routingId`). It cannot decrypt or inspect relying party identifiers (`rpId`), usernames, or passkey data.
* **No Application Logging or Persistence:** Cloudflare Workers observability and persistent invocation logs are disabled on the default relay. Stateless QR-initiated sessions write zero user rows to persistent storage, retain only transient connection state for active message delivery (enforcing a hard 5-minute maximum session lifetime), and discard all session state upon disconnection.
* **Hosting Infrastructure Metadata:** The default relay runs on **Cloudflare** infrastructure. While the relay application does not log personal data, Cloudflare may transiently process standard network metadata (such as source IP address, TLS/SNI connection parameters, and timestamps) to route traffic and provide DDoS protection. Refer to the [Cloudflare Privacy Policy](https://www.cloudflare.com/privacypolicy/) for details on infrastructure-level processing.

### 3.3 Third-Party & Custom Relays (No Developer Involvement)

You may choose to route traffic through third-party relays, or a peer device may specify a third-party or custom relay during a ceremony:

* **Authenticator Mode (Scanning a QR Code):** If you set **Extended Domain Settings** to `0` (Google's `cable.ua5v.com`) or any third-party/self-hosted custom domain ID (`256–65535`), traffic connects directly to that operator.
* **Client Mode (Displaying a QR Code):** When LibreCaBLE acts as an Android Credential Provider, the scanning authenticator device chooses the relay domain (typically Google `cable.ua5v.com`, Apple `cable.auth.com`, or another custom domain; if the peer device also uses an official LibreCaBLE build with default settings, Section 3.2 applies).

Whenever a third-party or custom relay is selected, your traffic **does not pass through the developer's servers**. The developer has no visibility into, control over, or responsibility for those connections; they are governed exclusively by the respective relay operator's privacy policy.

### 3.4 Digital Asset Links Verification (Client Mode Only)

When a native Android app (outside the local privileged browser allowlist) invokes LibreCaBLE as a Credential Provider, your device sends a direct HTTPS `GET` request (with redirects disabled) to `https://<rpId>/.well-known/assetlinks.json` to verify that the calling app's APK signing certificate is authorized for that domain. This request goes directly from your device to the relying party's web server and does not pass through the developer's relay.

---

## 4. Android Permissions Used

* **Nearby Devices (`BLUETOOTH_ADVERTISE`, `BLUETOOTH_SCAN`, `BLUETOOTH_CONNECT`):** Used solely for proximity verification (BLE EID advertisements) and direct BLE L2CAP transport. `BLUETOOTH_SCAN` is declared with `neverForLocation`; LibreCaBLE does not access or derive physical location data.
* **Internet (`INTERNET`):** Used for WebSocket tunnel transport (when needed) and Digital Asset Links verification in Client mode.
* **Foreground Service (`FOREGROUND_SERVICE`, `FOREGROUND_SERVICE_CONNECTED_DEVICE`):** Keeps the active session alive while Android displays system passkey or screen-lock prompts.
* **Credential Manager Origin (`CREDENTIAL_MANAGER_SET_ORIGIN`):** Allows Authenticator mode to specify the relying party origin (alongside `clientDataHash`) on privileged requests to Android's Credential Manager.

Additionally, the QR code prompt sets Android's `FLAG_SECURE` window flag to help prevent screenshots or screen recording of ephemeral QR secrets.

---

## 5. Security & Diagnostic Logs

Release builds strip debug and verbose logging calls (`Log.d` / `Log.v`) at build time and redact custom relay hostnames from network error messages. Any remaining warning or error messages (`Log.w` / `Log.e`) are written exclusively to your device's local Android system `logcat` buffer and are never collected or transmitted by LibreCaBLE.

---

## 6. Changes to This Policy

Updates to this Privacy Policy will be published in this repository with a revised effective date.

---

## 7. Contact

LibreCaBLE is maintained by **GN998**. If you have questions about this Privacy Policy, please open an issue on GitHub (please do not include sensitive personal information in public issues):

* **Issue Tracker:** [LibreCaBLE/issues](https://github.com/GN998/LibreCaBLE/issues)