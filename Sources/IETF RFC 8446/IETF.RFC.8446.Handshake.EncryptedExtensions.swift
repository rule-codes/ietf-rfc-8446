public import Binary

extension IETF.RFC.`8446`.Handshake {

    @frozen public struct EncryptedExtensions: Sendable, Hashable {

        public let extensions: [IETF.RFC.`8446`.Extension.Data]

        public init(extensions: [IETF.RFC.`8446`.Extension.Data]) throws(Error) {
            let blockLength = IETF.RFC.`8446`.Wire.extensionsBlockLength(extensions)
            guard blockLength <= 0xFFFF else {
                throw Error.extensionsTooLong(blockLength)
            }
            self.extensions = extensions
        }

        init(__unchecked: Void, extensions: [IETF.RFC.`8446`.Extension.Data]) {
            self.extensions = extensions
        }
    }
}

extension IETF.RFC.`8446`.Handshake.EncryptedExtensions {
    public static let handshakeType: IETF.RFC.`8446`.Handshake.MessageType = .encryptedExtensions
}

extension IETF.RFC.`8446`.Handshake.EncryptedExtensions: Binary.Serializable {
    public static func serialize<Buffer: RangeReplaceableCollection>(
        _ value: Self,
        into buffer: inout Buffer
    ) where Buffer.Element == Byte {
        IETF.RFC.`8446`.Wire.appendExtensions(value.extensions, into: &buffer)
    }

    public init<Bytes: Swift::Collection>(binary bytes: Bytes) throws(Error)
    where Bytes.Element == Byte {
        var reader = IETF.RFC.`8446`.Wire.Reader(Array(bytes))
        do throws(IETF.RFC.`8446`.Wire.Error) {
            let extensions = try reader.extensions()
            try reader.expectEnd()
            self.init(__unchecked: (), extensions: extensions)
        } catch {
            switch error {
            case .trailingData(let n): throw .trailingData(n)
            case .truncated, .lengthOverflow: throw .truncated
            }
        }
    }
}

extension IETF.RFC.`8446`.Handshake.EncryptedExtensions: IETF.RFC.`8446`.Handshake.Payload {
    public var message: IETF.RFC.`8446`.Handshake.Message {
        IETF.RFC.`8446`.Handshake.Message(self)
    }
}
