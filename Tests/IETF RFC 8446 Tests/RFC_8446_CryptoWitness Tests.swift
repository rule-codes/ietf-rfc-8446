import IETF_RFC_2104

@testable import IETF_RFC_8446

extension IETF.RFC.`8446`.KeySchedule.Witness {

    /// SHA-256 and HKDF (RFC 5869) over the fleet's own HMAC (RFC 2104) and SHA-256 (FIPS 180-4).
    static var sha256: IETF.RFC.`8446`.KeySchedule.Witness {
        let hmac = IETF.RFC.`2104`.HMAC(.sha256)
        return IETF.RFC.`8446`.KeySchedule.Witness(
            hashLength: 32,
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
