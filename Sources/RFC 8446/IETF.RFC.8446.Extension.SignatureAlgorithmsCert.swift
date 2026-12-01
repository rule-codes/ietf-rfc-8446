public import Binary

extension IETF.RFC.`8446`.Extension {

    public struct SignatureAlgorithmsCert: Sendable, Hashable {

        public let supportedSignatureAlgorithms: [SignatureScheme]

        public init(supportedSignatureAlgorithms: [SignatureScheme]) throws(Error) {
            guard (1...32766).contains(supportedSignatureAlgorithms.count) else {
                throw Error.invalidAlgorithmCount(supportedSignatureAlgorithms.count)
            }
            self.supportedSignatureAlgorithms = supportedSignatureAlgorithms
        }

        init(__unchecked: Void, supportedSignatureAlgorithms: [SignatureScheme]) {
            self.supportedSignatureAlgorithms = supportedSignatureAlgorithms
        }

        public var extensionData: IETF.RFC.`8446`.Extension.Data {
            IETF.RFC.`8446`.Extension.Data(__unchecked: (), type: Self.extensionType, data: self.bytes)
        }
    }
}

extension IETF.RFC.`8446`.Extension.SignatureAlgorithmsCert {
    public static let extensionType: IETF.RFC.`8446`.Extension.ExtensionType = .signatureAlgorithmsCert
}

extension IETF.RFC.`8446`.Extension.SignatureAlgorithmsCert: Binary.Serializable {
    public static func serialize<Buffer: RangeReplaceableCollection>(
        _ value: Self,
        into buffer: inout Buffer
    ) where Buffer.Element == Byte {
        IETF.RFC.`8446`.Wire.appendUInt16List(
            value.supportedSignatureAlgorithms.map(\.rawValue),
            into: &buffer
        )
    }

    public init<Bytes: Swift::Collection>(binary bytes: Bytes) throws(Error)
    where Bytes.Element == Byte {
        var reader = IETF.RFC.`8446`.Wire.Reader(Array(bytes))
        do {
            let values = try reader.uint16List()
            try reader.expectEnd()
            self.init(
                __unchecked: (),
                supportedSignatureAlgorithms: values.map(
                    IETF.RFC.`8446`.Extension.SignatureScheme.init(rawValue:)
                )
            )
        } catch {
            switch error {
            case .trailingData(let n): throw .trailingData(n)
            case .truncated, .lengthOverflow: throw .truncated
            }
        }
        self = try Self(supportedSignatureAlgorithms: supportedSignatureAlgorithms)
    }
}
