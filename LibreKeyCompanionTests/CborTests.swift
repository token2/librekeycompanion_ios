import XCTest
@testable import LibreKeyCompanion

/// Validates the CBOR codec against canonical RFC 7049 vectors and the CTAP
/// int-keyed map canonical ordering.
final class CborTests: XCTestCase {

    private func hex(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }

    func testUnsignedIntEncoding() {
        XCTAssertEqual(hex(Cbor.encode(.uint(0))), "00")
        XCTAssertEqual(hex(Cbor.encode(.uint(10))), "0a")
        XCTAssertEqual(hex(Cbor.encode(.uint(23))), "17")
        XCTAssertEqual(hex(Cbor.encode(.uint(24))), "1818")
        XCTAssertEqual(hex(Cbor.encode(.uint(100))), "1864")
        XCTAssertEqual(hex(Cbor.encode(.uint(1000))), "1903e8")
        XCTAssertEqual(hex(Cbor.encode(.uint(1000000))), "1a000f4240")
    }

    func testNegativeIntEncoding() {
        XCTAssertEqual(hex(Cbor.encode(.nint(-1))), "20")
        XCTAssertEqual(hex(Cbor.encode(.nint(-100))), "3863")
    }

    func testStringAndBytesEncoding() {
        XCTAssertEqual(hex(Cbor.encode(.text(""))), "60")
        XCTAssertEqual(hex(Cbor.encode(.text("a"))), "6161")
        XCTAssertEqual(hex(Cbor.encode(.text("IETF"))), "6449455446")
        XCTAssertEqual(hex(Cbor.encode(.bytes(Data([1,2,3,4])))), "4401020304")
    }

    func testCanonicalMapKeyOrdering() {
        // Provide keys out of order; canonical encoding must sort int keys ascending.
        // Expected: a2 01 6161 02 4101
        let map: [Cbor.MapKey: Cbor.Value] = [.int(2): .bytes(Data([1])), .int(1): .text("a")]
        XCTAssertEqual(hex(Cbor.encode(.map(map))), "a2016161024101")
    }

    func testCoseKeyCanonicalOrdering() {
        // Issue #5: COSE_Key (EC2, P-256, alg -25) must be ordered by encoded key:
        // 1 (01), 3 (03), -1 (20), -2 (21), -3 (22) — not numerically.
        let x = Data(repeating: 0xAA, count: 2), y = Data(repeating: 0xBB, count: 2)
        let cose: [Cbor.MapKey: Cbor.Value] = [
            .int(-3): .bytes(y), .int(-2): .bytes(x), .int(-1): .uint(1),
            .int(3): .nint(-25), .int(1): .uint(2),
        ]
        XCTAssertEqual(hex(Cbor.encode(.map(cose))),
                       "a5" + "0102" + "033818" + "2001" + "2142aaaa" + "2242bbbb")
    }

    func testLengthFirstOrderingAcrossKeyTypes() {
        // Shorter encoded key first, then bytewise:
        // 10 (0a) < -1 (20) < 100 (1864) < "z" (617a) < "aa" (626161)
        let map: [Cbor.MapKey: Cbor.Value] = [
            .text("aa"): .null, .int(100): .null, .text("z"): .null,
            .int(-1): .null, .int(10): .null,
        ]
        XCTAssertEqual(hex(Cbor.encode(.map(map))),
                       "a5" + "0af6" + "20f6" + "1864f6" + "617af6" + "626161f6")
    }

    func testDecodeRoundTrip() throws {
        let original: Cbor.Value = .map([.int(1): .text("a"), .int(2): .bytes(Data([1]))])
        let encoded = Cbor.encode(original)
        let decoded = try Cbor.decode(encoded)
        guard case .map(let m) = decoded else { return XCTFail("not a map") }
        XCTAssertEqual(m[.int(1)], .text("a"))
        XCTAssertEqual(m[.int(2)], .bytes(Data([1])))
    }

    func testDecodeNegativeInt() throws {
        XCTAssertEqual(try Cbor.decode(Data([0x20])), .nint(-1))
        XCTAssertEqual(try Cbor.decode(Data([0x38, 0x63])), .nint(-100))
    }
}
