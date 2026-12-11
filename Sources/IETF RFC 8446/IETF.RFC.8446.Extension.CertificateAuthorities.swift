public import Binary

extension IETF.RFC.`8446`.Extension {

    @frozen public struct CertificateAuthorities: Sendable, Hashable {

        public let authorities: [[Byte]]

        public init(authorities: [[Byte]]) throws(Error) {
            for authority in authorities {
                guard (1...0xFFFF).contains(authority.count) else {
                    throw Error.invalidAuthorityLength(authority.count)
                }
            }
            let blockLength = authorities.reduce(0) { $0 + 2 + $1.count }
            guard blockLength <= 0xFFFD else {
                throw Error.authoritiesTooLong(blockLength)
            }
            self.authorities = authorities
        }

        init(__unchecked: Void, authorities: [[Byte]]) {
            self.authorities = authorities
        }
    }
}

extension IETF.RFC.`8446`.Extension.CertificateAuthorities {
    public static let extensionType: IETF.RFC.`8446`.ExtensionType = .certificateAuthorities
}

extension IETF.RFC.`8446`.Extension.CertificateAuthorities: Binary.Serializable {
    public static func serialize<Buffer: RangeReplaceableCollection>(
        _ value: Self,
        into buffer: inout Buffer
    ) where Buffer.Element == Byte {
        var block: [Byte] = []
        for authority in value.authorities {
            IETF.RFC.`8446`.Wire.appendVector16(authority, into: &block)
        }
        IETF.RFC.`8446`.Wire.appendVector16(block, into: &buffer)
    }

    public init<Bytes: Swift::Collection>(binary bytes: Bytes) throws(Error)
    where Bytes.Element == Byte {
        var reader = IETF.RFC.`8446`.Wire.Reader(Array(bytes))
        do throws(IETF.RFC.`8446`.Wire.Error) {
            let block = try reader.vector16()
            var sub = IETF.RFC.`8446`.Wire.Reader(block)
            let authorities = try sub.elements(minimumSize: 2) { cursor throws(IETF.RFC.`8446`.Wire.Error) in
                try cursor.vector16()
            }
            try reader.expectEnd()
            self.init(__unchecked: (), authorities: authorities)
        } catch {
            switch error {
            case .trailingData(let n): throw .trailingData(n)
            case .truncated, .lengthOverflow: throw .truncated
            }
        }
        self = try Self(authorities: authorities)
    }
}

extension IETF.RFC.`8446`.Extension.CertificateAuthorities: IETF.RFC.`8446`.Extension.Payload {
    public var extensionData: IETF.RFC.`8446`.Extension.Data {
        IETF.RFC.`8446`.Extension.Data(self)
    }
}
