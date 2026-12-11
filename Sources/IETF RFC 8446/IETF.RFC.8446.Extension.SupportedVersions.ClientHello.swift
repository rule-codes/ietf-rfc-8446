public import Binary

extension IETF.RFC.`8446`.Extension.SupportedVersions {

    @frozen public struct ClientHello: Sendable, Hashable {

        public let versions: [IETF.RFC.`8446`.ProtocolVersion]

        public init(
            versions: [IETF.RFC.`8446`.ProtocolVersion]
        ) throws(IETF.RFC.`8446`.Extension.SupportedVersions.Error) {
            guard (1...127).contains(versions.count) else {
                throw .invalidVersionCount(versions.count)
            }
            self.versions = versions
        }
    }
}

extension IETF.RFC.`8446`.Extension.SupportedVersions.ClientHello: Binary.Serializable {
    public static func serialize<Buffer: RangeReplaceableCollection>(
        _ value: Self,
        into buffer: inout Buffer
    ) where Buffer.Element == Byte {
        var block: [Byte] = []
        for version in value.versions {
            version.serialize(into: &block)
        }
        IETF.RFC.`8446`.Wire.appendVector8(block, into: &buffer)
    }

    public init<Bytes: Swift::Collection>(
        binary bytes: Bytes
    ) throws(IETF.RFC.`8446`.Extension.SupportedVersions.Error)
    where Bytes.Element == Byte {
        var reader = IETF.RFC.`8446`.Wire.Reader(Array(bytes))
        let versions: [IETF.RFC.`8446`.ProtocolVersion]
        do throws(IETF.RFC.`8446`.Wire.Error) {
            let block = try reader.vector8()
            var sub = IETF.RFC.`8446`.Wire.Reader(block)
            versions = try sub.elements(minimumSize: 2) { cursor throws(IETF.RFC.`8446`.Wire.Error) in
                IETF.RFC.`8446`.ProtocolVersion(rawValue: try cursor.uint16())
            }
            try reader.expectEnd()
        } catch {
            switch error {
            case .trailingData(let n): throw .trailingData(n)
            case .truncated, .lengthOverflow: throw .truncated
            }
        }
        try self.init(versions: versions)
    }
}

extension IETF.RFC.`8446`.Extension.SupportedVersions.ClientHello: IETF.RFC.`8446`.Extension.Payload {
    static var extensionType: IETF.RFC.`8446`.ExtensionType { IETF.RFC.`8446`.Extension.SupportedVersions.extensionType }

    public var extensionData: IETF.RFC.`8446`.Extension.Data {
        IETF.RFC.`8446`.Extension.Data(self)
    }
}
