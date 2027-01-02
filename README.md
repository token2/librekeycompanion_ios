# Libre Key Companion - iOS




An iOS (SwiftUI) port of [token2/librekeycompanion](https://github.com/token2/librekeycompanion), <img align="right" src="https://raw.githubusercontent.com/token2/librekeycompanion/refs/heads/main/logo.svg"><br><br>
a manufacturer-agnostic manager for hardware security keys.



> **Scope:** manages keys over **NFC** and **USB-C**. OATH, Token2 OTP and FIDO2
> management all work over both transports; the USB path adds the multi-touch
> flows (e.g. fingerprint enrollment) that NFC can't hold a session for.
> See *Transports* below for the one iOS limitation and how it's worked around.




## Transports (read this first)

The app talks to keys over two transports, abstracted behind a single
`KeyTransport` protocol so the applet layers don't care which is in use:

| Transport | API | iOS | Notes |
|-----------|-----|:---:|-------|
| NFC ISO-7816 APDUs | CoreNFC `NFCISO7816Tag` | ✅ | Raw APDU exchange, GET RESPONSE chaining, extended length. One operation per tap. |
| USB-C CCID smart-card | CryptoTokenKit `TKSmartCard` (iOS 16.1+) | ✅ | Arbitrary APDUs to the CCID applets: OATH, Token2 OTP, PIV, OpenPGP — **and FIDO2** (see below). |
| USB-C CTAPHID | — | ❌ | iOS exposes no third-party CTAPHID/USB-HID access. USB FIDO2 requires a compatible CCID interface. |

On USB, the app first checks for the **Token2 OTP tunnel** (firmware **R3.4+**,
independent of the OTP password lock). This works even when selecting the FIDO
applet directly would return `6A81`. If the provider is absent or declines the
key, the app tries **standard FIDO over CCID** in the same smart-card session.
This works with RS-Key and [compatible YubiKeys](https://docs.yubico.com/hardware/yubikey/yk-tech-manual/yk5-apps-fido.html)
(firmware 5.8 or later) with FIDO2 and CCID enabled. For keys without either
USB path, use NFC if supported.

Because a USB (`TKSmartCard`) session **stays open** while the user interacts with
the key, multi-touch flows work over USB that NFC can't do — notably FIDO2
**fingerprint enrollment** and Token2 OTP **fingerprint unlock**, where the key
must stay powered across touches. Over NFC each operation is a separate short
session, so those flows are USB-only.

### To run on a device
1. An **Apple Developer account** (NFC entitlements required).
2. Apple must grant the **Near Field Communication Tag Reading** capability on the App ID.
3. `Info.plist` provides `NFCReaderUsageDescription`; the entitlements file lists
   every AID under `...iso7816.select-identifiers`. Keep that list in sync with
   `NFCTransport.AID`.




<a href="https://apps.apple.com/app/id6785083417"><img src="appstore.svg" width=150 align=right  alt="Get it on AppStore" ></a>


Or simply install it from the App Store.


NFC ISO-7816 and USB CryptoTokenKit do **not** work in the iOS Simulator — test on
a physical iPhone (iPhone 7 or newer; USB-C smart-card access needs a USB-C iPhone
and iOS 16.1+).

## Status by module

| Module | State | Notes |
|--------|-------|-------|
| OATH (TOTP/HOTP) | ✅ Implemented | List, live codes, add (QR + paste), delete (swipe), touch-required, HOTP counter, password-protected applets (VALIDATE unlock). Core verified against RFC 4226/6238; PUT/DELETE/VALIDATE framing tested against the YKOATH spec; PBKDF2 against RFC 6070 |
| Transport (NFC) | ✅ Implemented | APDU + GET RESPONSE chaining, extended length |
| Transport (USB-C CCID) | ✅ Implemented | `TKSmartCard` via CryptoTokenKit; auto-read on plug-in (slot polling), session held open across touches |
| MDS | ✅ Implemented | 102-entry bundled starter set + in-app update that fetches the live MDS3 JWT blob from mds3.fidoalliance.org. Info tab shows entry count, source, last-updated, and an update button. Resolves AAGUID→model/certification in the FIDO2 tab. Ported from fido/MdsRepository.kt |
| FIDO2 mgmt | ✅ Implemented (NFC + USB) | Full management UI: getInfo, PIN retries, set/change PIN, raise minimum PIN length, alwaysUV toggle, list/delete passkeys, list/rename/delete fingerprints, FIDO2 reset. Over NFC via the ISO-7816 CTAP binding; over USB via the `Token2USBFido` OTP-applet tunnel or standard CCID. Fingerprint **enrollment** needs a USB session (see Transports). CBOR + PIN/UV v1/v2 crypto ported from `fido/ctap/` |
| Token2 OTP | ✅ Implemented | Auto-detected on scan. Read + manual-entry form (issuer/account/secret/algorithm/period/digits/touch) with QR populating editable fields, plus write/delete. On firmware **R3.4+**, also set/change/remove the on-device **OTP PIN** (privacy protection) and unlock PIN-protected codes for view/add/delete. **Fingerprint unlock** (Bio keys, **USB only**) lets a fingerprint touch unlock protected codes as an alternative to the PIN — for read, add, and delete — and can be enabled/disabled from the key menu. ECDH-P256/AES crypto + codec ported from `token2/`, validated against spec §10.1/§10.2; the PIN session crypto (HMAC-SHA256 ladder, AES-CBC verify/set/change) validated against the reference vectors in `Token2PinCryptoTests`, and the fingerprint EncConfig/capture-poll (§1.14/§1.20) in `Token2FingerprintTests` |
| OpenPGP (read) | 🟧 Skeleton | Needs Application-Related-Data BER-TLV parser |
| PIV (read) | 🟧 Skeleton | Needs DER/X.509 parser from `piv/` |

Skeletons SELECT the correct AID and frame the right APDUs; the parsers/crypto
marked `PORTING NOTE` must be ported and re-validated against the same spec
vectors the original uses before they are trusted. They currently throw a clear
"not yet ported" error rather than returning unverified data.

## How FIDO2 reaches the key

FIDO2 commands go through a `CtapChannel` (`FIDO/CTAP/CtapChannel.swift`), which
has two implementations:

- **`StandardCtapChannel`** — the ISO-7816 CTAP binding: SELECT the FIDO AID
  (`A0000006472F0001`), then `80 10 00 00` + command byte + CBOR. This is what
  **NFC** and keys exposing the FIDO applet on **USB CCID** use.
- **Token2 USB tunnel** (`Token2USBFido` package + `Token2UsbFidoProvider`) — for
  a key attached over USB-C, where the standard binding isn't reachable. CTAP2 is
  tunnelled through the Token2 OTP applet (`F00000014F747001`):
  `CLA 80 / INS C5 / P1P2 03 00`, body = CTAP command byte + CBOR, response = CTAP
  status byte + CBOR. A vendor variant (`P1P2 02 0A`) applies `setMinPINLength` to
  the alphanumeric minimum.

At launch `UsbFido.registerBuiltIns()` registers the optional provider. The
CryptoTokenKit slot name (`TOKEN2…`) is only a hint. A tunnelled `getInfo` must
succeed before the provider claims the key. Each new USB session probes its
own key. A failed operation is never replayed on another channel.

## Layout

```
LibreKeyCompanion/
├── App/            App entry point + KeySession (transport coordinator)
├── Transport/      APDU, KeyTransport protocol, NFCTransport (CoreNFC),
│                   CCIDTransport (CryptoTokenKit), USBMonitor
├── OATH/           RFC 4226/6238 core, YKOATH applet, Base32, otpauth, TLV
├── Token2/         Token2 on-device OTP (PIN + fingerprint)
├── FIDO/CTAP/      CTAP2 client, CtapChannel (NFC, USB CCID, vendor tunnel)
├── OpenPGP/        OpenPGP card read-only (skeleton)
├── PIV/            PIV read-only (skeleton)
├── MDS/            FIDO metadata model + repository
├── UI/             SwiftUI: Info / OTP / FIDO2 tabs
└── Resources/      Info.plist, entitlements, asset catalog
Token2USBFido/            Swift package: CTAP2-over-OTP USB tunnel for Token2 keys
LibreKeyCompanionTests/   Spec-vector tests (RFC 4226/6238, Base32, TLV, APDU,
                          Token2 PIN/fingerprint crypto)
```

## Screenshots

<img width="350" alt="screenshot 1" src="https://github.com/user-attachments/assets/a054f66f-a228-415a-b710-0b751ece5c12" />


  <img width="350" alt="screenshot 2" src="https://github.com/user-attachments/assets/755f7df2-b521-4bfd-b3ce-63e38911a66c" />

  
  <img width="350" alt="screenshot 3" src="https://github.com/user-attachments/assets/1685d283-67ce-4d8e-bf9b-1473f5b0f086" />

  
  <img width="350" alt="screenshot 4" src="https://github.com/user-attachments/assets/0a3cf92f-ba7b-4ac3-8585-da79f27e0478" />

  
  <img width="350" alt="screenshot 5" src="https://github.com/user-attachments/assets/c43e88a2-89d9-4194-ab2c-165ec4b877b2" />

<img width="350" alt="image" src="https://github.com/user-attachments/assets/48cbc6fa-12b4-47f4-809a-1f71cc8c6757" />

## Correctness

Following the original's principle of verifying security-sensitive logic against
**published spec test vectors**, `OATHCoreTests` checks the full RFC 4226 and
RFC 6238 vector sets, Base32 decoding, otpauth parsing, TLV round-trips, and
extended-length APDU encoding. `YKOATHFramingTests` uses a mock transport to
assert the PUT/DELETE byte layout — touch property byte (0x78 0x02), 4-byte HOTP
IMF (0x7A), and the DELETE name TLV — against the
[YKOATH protocol spec](https://developers.yubico.com/OATH/YKOATH_Protocol.html).
`OATHPasswordTests` pins the password path: PBKDF2-HMAC-SHA1 against the RFC 6070
vectors, HMAC-SHA1 against RFC 2202, and the VALIDATE handshake — request framing,
mutual-authentication check, and the 6982-means-locked mapping — against a scripted
mock card. The HOTP/TOTP math and the IMF/property encoding were additionally
cross-checked against Python during development. The Token2 PIN session crypto and
the fingerprint EncConfig/capture-poll are pinned by `Token2PinCryptoTests` and
`Token2FingerprintTests`.

## Password-protected OATH

A YubiKey whose OATH applet has a password answers SELECT normally, then rejects
every instruction with `SW 6982` until VALIDATE succeeds. The app derives the
access key as PBKDF2-HMAC-SHA1(UTF-8 password, salt = the applet's device ID,
1000 iterations, 16 bytes), sends VALIDATE, and verifies the applet's own proof
over a random challenge before trusting the channel.

The password is **not** a PIN — a wrong attempt consumes no retry counter and
cannot lock the key. The derived key is held in memory for the session only
(never written to disk, cleared when a USB key is unplugged), so consecutive taps
don't re-prompt. Because each NFC operation is its own session, entering the
password resumes the interrupted operation on the next tap.

## Adding credentials

The OTP tab adds credentials by **QR scan** (AVFoundation, needs
`NSCameraUsageDescription` + a physical device) or by pasting an `otpauth://`
URI, with an optional **require-touch** toggle. Deleting is swipe-to-delete on a
credential row. Over NFC each operation is one tap.

## Brand assets

The app icon (`Assets.xcassets/AppIcon.appiconset/icon-1024.png`) and the in-app
logo (`Assets.xcassets/Logo.imageset`) are rasterized from the original Token2
`logo.svg`. The app icon is rendered full-bleed (squared corners, no alpha) so
iOS applies its own corner mask; the in-app logo keeps the rounded-square form
and transparency.

## License

Inherits the original project's MIT license.
