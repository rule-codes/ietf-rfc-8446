public import Binary

extension IETF.RFC.`8446`.Extension {

    @frozen public struct Cookie: Sendable, Hashable {

        public let cookie: [Byte]

        public init(cookie: [Byte]) throws(Error) {
            guard (1...0xFFFD).contains(cookie.count) else {
                throw Error.invalidCookieLength(cookie.count)
            }
            self.cookie = cookie
        }

        init(__unchecked: Void, cookie: [Byte]) {
            self.cookie = cookie
        }
    }
}

extension IETF.RFC.`8446`.Extension.Cookie {
    public static let extensionType: IETF.RFC.`8446`.ExtensionType = .cookie
}

extension IETF.RFC.`8446`.Extension.Cookie: Binary.Serializable {
    public static func serialize<Buffer: RangeReplaceableCollection>(
        _ value: Self,
        into buffer: inout Buffer
    ) where Buffer.Element == Byte {
        IETF.RFC.`8446`.Wire.appendVector16(value.cookie, into: &buffer)
    }

    public init<Bytes: Swift::Collection>(binary bytes: Bytes) throws(Error)
    where Bytes.Element == Byte {
        var reader = IETF.RFC.`8446`.Wire.Reader(Array(bytes))
        do throws(IETF.RFC.`8446`.Wire.Error) {
            let cookie = try reader.vector16()
            try reader.expectEnd()
            self.init(__unchecked: (), cookie: cookie)
        } catch {
            switch error {
            case .trailingData(let n): throw .trailingData(n)
            case .truncated, .lengthOverflow: throw .truncated
            }
        }
        self = try Self(cookie: cookie)
    }
}

extension IETF.RFC.`8446`.Extension.Cookie: IETF.RFC.`8446`.Extension.Payload {
    public var extensionData: IETF.RFC.`8446`.Extension.Data {
        IETF.RFC.`8446`.Extension.Data(self)
    }
}
