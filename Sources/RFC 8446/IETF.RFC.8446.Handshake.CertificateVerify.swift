public import Binary

extension IETF.RFC.`8446`.Handshake {

    public struct CertificateVerify: Sendable, Hashable {

        public let algorithm: IETF.RFC.`8446`.Extension.SignatureScheme

        public let signature: [Byte]

        public init(
            algorithm: IETF.RFC.`8446`.Extension.SignatureScheme,
            signature: [Byte]
        ) throws(Error) {
            guard signature.count <= 0xFFFF else {
                throw Error.signatureTooLong(signature.count)
            }
            self.algorithm = algorithm
            self.signature = signature
        }

        init(__unchecked: Void, algorithm: IETF.RFC.`8446`.Extension.SignatureScheme, signature: [Byte]) {
            self.algorithm = algorithm
            self.signature = signature
        }

        public var message: IETF.RFC.`8446`.Handshake.Message {
            IETF.RFC.`8446`.Handshake.Message(__unchecked: (), type: Self.handshakeType, body: self.bytes)
        }
    }
}

extension IETF.RFC.`8446`.Handshake.CertificateVerify {
    public static let handshakeType: IETF.RFC.`8446`.Handshake.MessageType = .certificateVerify
}

extension IETF.RFC.`8446`.Handshake.CertificateVerify: Binary.Serializable {
    public static func serialize<Buffer: RangeReplaceableCollection>(
        _ verify: Self,
        into buffer: inout Buffer
    ) where Buffer.Element == Byte {
        buffer.append(contentsOf: verify.algorithm.rawValue.bytes(endianness: .big))
        IETF.RFC.`8446`.Wire.appendVector16(verify.signature, into: &buffer)
    }

    public init<Bytes: Swift::Collection>(binary bytes: Bytes) throws(Error)
    where Bytes.Element == Byte {
        var reader = IETF.RFC.`8446`.Wire.Reader(Array(bytes))
        do {
            let algorithm = try reader.uint16()
            let signature = try reader.vector16()
            try reader.expectEnd()
            self.init(
                __unchecked: (),
                algorithm: IETF.RFC.`8446`.Extension.SignatureScheme(rawValue: algorithm),
                signature: signature
            )
        } catch {
            switch error {
            case .trailingData(let n): throw .trailingData(n)
            case .truncated, .lengthOverflow: throw .truncated
            }
        }
    }
}
