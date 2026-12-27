public import Binary

extension IETF.RFC.`8446`.Extension {

    @frozen public struct PskKeyExchangeModes: Hashable {

        public let keModes: [PskKeyExchangeMode]

        public init(keModes: [PskKeyExchangeMode]) throws(Error) {
            guard (1...255).contains(keModes.count) else {
                throw Error.invalidModeCount(keModes.count)
            }
            self.keModes = keModes
        }

        init(__unchecked: Void, keModes: [PskKeyExchangeMode]) {
            self.keModes = keModes
        }
    }
}

extension IETF.RFC.`8446`.Extension.PskKeyExchangeModes {
    public static let extensionType: IETF.RFC.`8446`.ExtensionType = .pskKeyExchangeModes
}

extension IETF.RFC.`8446`.Extension.PskKeyExchangeModes: Binary.Serializable {
    public static func serialize<Buffer: RangeReplaceableCollection>(
        _ value: Self,
        into buffer: inout Buffer
    ) where Buffer.Element == Byte {
        IETF.RFC.`8446`.Wire.appendLength8(value.keModes.count, into: &buffer)
        for mode in value.keModes {
            buffer.append(mode.byte)
        }
    }

    public init<Bytes: Swift::Collection>(binary bytes: Bytes) throws(Error)
    where Bytes.Element == Byte {
        var reader = IETF.RFC.`8446`.Wire.Reader(Array(bytes))
        do throws(IETF.RFC.`8446`.Wire.Error) {
            var modes = try reader.block8()
            let keModes = try modes.elements(minimumSize: 1) { cursor throws(IETF.RFC.`8446`.Wire.Error) in
                IETF.RFC.`8446`.Extension.PskKeyExchangeMode(rawValue: try cursor.byte())
            }
            try reader.expectEnd()
            self.init(__unchecked: (), keModes: keModes)
        } catch {
            switch error {
            case .trailingData(let n): throw .trailingData(n)
            case .truncated: throw .truncated
            }
        }
        self = try Self(keModes: keModes)
    }
}

extension IETF.RFC.`8446`.Extension.PskKeyExchangeModes: IETF.RFC.`8446`.Extension.Payload {
    public var extensionData: IETF.RFC.`8446`.Extension.Data {
        IETF.RFC.`8446`.Extension.Data(self)
    }
}
