import IETF_RFC_2104
import Testing
@testable import IETF_RFC_8446

extension IETF.RFC.`8446`.KeySchedule.Witness {

    static var sha256: IETF.RFC.`8446`.KeySchedule.Witness {
        witness(IETF.RFC.`2104`.HMAC(.sha256), hashLength: 32)
    }

    static var sha384: IETF.RFC.`8446`.KeySchedule.Witness {
        witness(IETF.RFC.`2104`.HMAC(.sha384), hashLength: 48)
    }

    static func witness(_ hmac: IETF.RFC.`2104`.HMAC, hashLength: UInt16) -> IETF.RFC.`8446`.KeySchedule.Witness {
        IETF.RFC.`8446`.KeySchedule.Witness(
            hashLength: hashLength,
            hash: { message in
                hmac.hash(message.map(\.underlying)).map(Byte.init(bitPattern:))
            },
            extract: { salt, ikm in
                hmac.code(for: ikm.map(\.underlying), key: salt.map(\.underlying)).map(Byte.init(bitPattern:))
            },
            expand: { prk, info, length in
                let key = prk.map(\.underlying)
                let infoBytes = info.map(\.underlying)
                var okm: [UInt8] = []
                var previousBlock: [UInt8] = []
                var counter: UInt8 = 1
                while okm.count < length {
                    previousBlock = hmac.code(for: previousBlock + infoBytes + [counter], key: key)
                    okm.append(contentsOf: previousBlock)
                    counter &+= 1
                }
                return okm.prefix(length).map(Byte.init(bitPattern:))
            }
        )
    }
}

private enum StoredWitness {
    static let witness: IETF.RFC.`8446`.KeySchedule.Witness = .sha256
}

extension IETF.RFC.`8446`.KeySchedule.Witness {
    @Suite struct Integration {
        @Test func `a static let stores a witness`() {
            #expect(StoredWitness.witness.hashLength == 32)
        }
    }
}
