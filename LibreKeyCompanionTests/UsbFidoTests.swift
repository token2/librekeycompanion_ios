import XCTest
@testable import LibreKeyCompanion

final class UsbFidoTests: XCTestCase {
    private final class Card: KeyTransport {
        let isConnected = true
        var sent: [Data] = []
        var replies: [APDUResponse]

        init(_ replies: [APDUResponse]) { self.replies = replies }

        func transmit(_ apdu: APDU) async throws -> APDUResponse {
            sent.append(apdu.encoded())
            guard !replies.isEmpty else { throw KeyError.notConnected }
            return replies.removeFirst()
        }
    }

    private let select = Data([0, 0xA4, 4, 0, 8, 0xA0, 0, 0, 6, 0x47, 0x2F, 0, 1, 0])
    private let getInfo = Data([0x80, 0x10, 0, 0, 1, 4, 0])
    private let ok = APDUResponse(raw: Data([0x90, 0]))
    private let info = APDUResponse(data: Data([0, 0xA1, 1, 0x81, 0x68]) + Data("FIDO_2_0".utf8),
                                    sw1: 0x90, sw2: 0)

    func testStandardCCIDWithoutProviderOrSlotName() async throws {
        let card = Card([ok, info, ok, info])
        let channel = try await UsbFido.channel(for: card, slotName: nil, provider: nil)
        let applet = FIDOApplet(channel: try XCTUnwrap(channel))
        XCTAssertFalse(applet.supportsAlphanumericMinPin)
        for _ in 1...2 {
            let result = try await applet.getInfo()
            XCTAssertTrue(result.isFido2)
        }
        XCTAssertEqual(card.sent, [select, getInfo, select, getInfo])
    }

    func testUnsupportedUSBLeavesNFCEnabled() async throws {
        for status in [[UInt8(0x6A), 0x82], [0x6A, 0x81], [0x6D, 0]] {
            let card = Card([APDUResponse(raw: Data(status))])
            let channel = try await UsbFido.channel(for: card, slotName: "Reader", provider: nil)
            XCTAssertNil(channel)
            XCTAssertEqual(card.sent, [select])
        }
        let nfc = Card([ok, info])
        let applet = FIDOApplet(transport: nfc)
        XCTAssertFalse(applet.holdsSession)
        let result = try await applet.getInfo()
        XCTAssertTrue(result.isFido2)
        XCTAssertEqual(nfc.sent, [select, getInfo])
    }

    func testConnectionAndSecurityErrorsPropagate() async throws {
        let removed = Card([])
        do {
            _ = try await UsbFido.channel(for: removed, slotName: nil, provider: nil)
            XCTFail("Card removal must not be reported as a missing FIDO applet")
        } catch KeyError.notConnected {}
        let denied = Card([APDUResponse(raw: Data([0x69, 0x82]))])
        do {
            _ = try await UsbFido.channel(for: denied, slotName: nil, provider: nil)
            XCTFail("Security status must reach the caller")
        } catch KeyError.unexpectedStatus(0x6982) {}
    }

    #if canImport(Token2USBFido)
    private let selectOTP = Data([0, 0xA4, 4, 0, 8, 0xF0, 0, 0, 1, 0x4F, 0x74, 0x70, 1, 0])
    private let tunnelInfo = Data([0x80, 0xC5, 3, 0, 1, 4, 0])

    func testToken2TunnelStillWinsAndKeepsItsExtensions() async throws {
        let card = Card([ok, info, ok, info])
        let channel = try await UsbFido.channel(for: card, slotName: "TOKEN2", provider: Token2UsbFidoProvider())
        let applet = FIDOApplet(channel: try XCTUnwrap(channel))
        XCTAssertTrue(applet.supportsAlphanumericMinPin)
        XCTAssertTrue(applet.holdsSession)
        let result = try await applet.getInfo()
        XCTAssertTrue(result.isFido2)
        XCTAssertEqual(card.sent, [selectOTP, tunnelInfo, selectOTP, tunnelInfo])
    }

    func testDeclinedTunnelAndNonToken2ReadersUseStandardCCID() async throws {
        let provider = Token2UsbFidoProvider()
        for name in ["Token2 Pico", "RS-Key", "YubiKey"] {
            let token2 = name == "Token2 Pico"
            let missing = APDUResponse(raw: Data([0x6A, 0x82]))
            let card = Card(token2 ? [missing, ok, info] : [ok, info])
            let channel = try await UsbFido.channel(for: card, slotName: name, provider: provider)
            let applet = FIDOApplet(channel: try XCTUnwrap(channel))
            XCTAssertFalse(applet.supportsAlphanumericMinPin)
            let result = try await applet.getInfo()
            XCTAssertTrue(result.isFido2)
            XCTAssertEqual(card.sent, token2 ? [selectOTP, select, getInfo] : [select, getInfo])
        }
    }

    func testNoRetryAfterTunnelCommandFails() async throws {
        let card = Card([ok, info, ok, APDUResponse(raw: Data([0x69, 0x85]))])
        let channel = try await UsbFido.channel(for: card, slotName: "TOKEN2", provider: Token2UsbFidoProvider())
        let applet = FIDOApplet(channel: try XCTUnwrap(channel))
        do {
            _ = try await applet.getInfo()
            XCTFail("A command error must not trigger a standard CCID retry")
        } catch KeyError.unexpectedStatus(0x6985) {}
        XCTAssertEqual(card.sent, [selectOTP, tunnelInfo, selectOTP, tunnelInfo])
    }
    #endif
}
