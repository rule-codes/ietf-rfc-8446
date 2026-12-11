public import Binary

extension IETF.RFC.`8446`.Handshake {

    @frozen public struct CertificateRequest: Sendable, Hashable {

        public let certificateRequestContext: [Byte]

        public let extensions: [IETF.RFC.`8446`.Extension.Data]

        public init(
            certificateRequestContext: [Byte] = [],
            extensions: [IETF.RFC.`8446`.Extension.Data]
        ) throws(Error) {
            guard certificateRequestContext.count <= 0xFF else {
                throw Error.invalidContextLength(certificateRequestContext.count)
            }
            let blockLength = IETF.RFC.`8446`.Wire.extensionsBlockLength(extensions)
            guard blockLength <= 0xFFFF else {
                throw Error.extensionsTooLong(blockLength)
            }
            self.certificateRequestContext = certificateRequestContext
            self.extensions = extensions
        }

        init(
            __unchecked: Void,
            certificateRequestContext: [Byte],
            extensions: [IETF.RFC.`8446`.Extension.Data]
        ) {
            self.certificateRequestContext = certificateRequestContext
            self.extensions = extensions
        }
    }
}

extension IETF.RFC.`8446`.Handshake.CertificateRequest {
    public static let handshakeType: IETF.RFC.`8446`.Handshake.MessageType = .certificateRequest
}

extension IETF.RFC.`8446`.Handshake.CertificateRequest: Binary.Serializable {
    public static func serialize<Buffer: RangeReplaceableCollection>(
        _ request: Self,
        into buffer: inout Buffer
    ) where Buffer.Element == Byte {
        IETF.RFC.`8446`.Wire.appendVector8(request.certificateRequestContext, into: &buffer)
        IETF.RFC.`8446`.Wire.appendExtensions(request.extensions, into: &buffer)
    }

    public init<Bytes: Swift::Collection>(binary bytes: Bytes) throws(Error)
    where Bytes.Element == Byte {
        var reader = IETF.RFC.`8446`.Wire.Reader(Array(bytes))
        do throws(IETF.RFC.`8446`.Wire.Error) {
            let context = try reader.vector8()
            let extensions = try reader.extensions()
            try reader.expectEnd()
            self.init(__unchecked: (), certificateRequestContext: context, extensions: extensions)
        } catch {
            switch error {
            case .trailingData(let n): throw .trailingData(n)
            case .truncated, .lengthOverflow: throw .truncated
            }
        }
    }
}

extension IETF.RFC.`8446`.Handshake.CertificateRequest: IETF.RFC.`8446`.Handshake.Payload {
    public var message: IETF.RFC.`8446`.Handshake.Message {
        IETF.RFC.`8446`.Handshake.Message(self)
    }
}
