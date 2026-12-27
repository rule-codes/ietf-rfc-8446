import Addition
public import Binary

extension IETF.RFC.`8446`.Handshake.Certificate {

    @frozen public struct Entry: Hashable {

        public let certificateData: [Byte]

        public let extensions: [IETF.RFC.`8446`.Extension.Data]

        public init(
            certificateData: [Byte],
            extensions: [IETF.RFC.`8446`.Extension.Data] = []
        ) throws(IETF.RFC.`8446`.Handshake.Certificate.Error) {
            guard (1...0xFF_FFFF).contains(certificateData.count) else {
                throw .invalidCertificateDataLength(certificateData.count)
            }
            let blockLength = IETF.RFC.`8446`.Wire.extensionsBlockLength(extensions)
            guard blockLength <= 0xFFFF else {
                throw .entryExtensionsTooLong(blockLength)
            }
            self.certificateData = certificateData
            self.extensions = extensions
        }

        init(__unchecked: Void, certificateData: [Byte], extensions: [IETF.RFC.`8446`.Extension.Data]) {
            self.certificateData = certificateData
            self.extensions = extensions
        }
    }
}

extension IETF.RFC.`8446`.Handshake.Certificate.Entry: Binary.Serializable {
    public static func serialize<Buffer: RangeReplaceableCollection>(
        _ entry: Self,
        into buffer: inout Buffer
    ) where Buffer.Element == Byte {
        IETF.RFC.`8446`.Wire.appendVector24(entry.certificateData, into: &buffer)
        IETF.RFC.`8446`.Wire.appendExtensions(entry.extensions, into: &buffer)
    }
}

extension IETF.RFC.`8446`.Handshake.Certificate.Entry {
    var encodedLength: Int {
        Addition.saturating(5 + certificateData.count, IETF.RFC.`8446`.Wire.extensionsBlockLength(extensions))
    }

    init(reading reader: inout IETF.RFC.`8446`.Wire.Reader) throws(IETF.RFC.`8446`.Wire.Error) {
        let data = try reader.vector24()
        let entryExtensions = try reader.extensions()
        self.init(
            __unchecked: (),
            certificateData: data,
            extensions: entryExtensions
        )
    }
}
