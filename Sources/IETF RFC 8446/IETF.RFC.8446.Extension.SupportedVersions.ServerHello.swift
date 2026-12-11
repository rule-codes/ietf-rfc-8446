public import Binary

extension IETF.RFC.`8446`.Extension.SupportedVersions {

    @frozen public struct ServerHello: Sendable, Hashable {

        public let selectedVersion: IETF.RFC.`8446`.ProtocolVersion

        public init(selectedVersion: IETF.RFC.`8446`.ProtocolVersion) {
            self.selectedVersion = selectedVersion
        }
    }
}

extension IETF.RFC.`8446`.Extension.SupportedVersions.ServerHello: Binary.Serializable {
    public static func serialize<Buffer: RangeReplaceableCollection>(
        _ value: Self,
        into buffer: inout Buffer
    ) where Buffer.Element == Byte {
        value.selectedVersion.serialize(into: &buffer)
    }

    public init<Bytes: Swift::Collection>(
        binary bytes: Bytes
    ) throws(IETF.RFC.`8446`.Extension.SupportedVersions.Error)
    where Bytes.Element == Byte {
        var reader = IETF.RFC.`8446`.Wire.Reader(Array(bytes))
        do throws(IETF.RFC.`8446`.Wire.Error) {
            let version = try reader.uint16()
            try reader.expectEnd()
            self.init(selectedVersion: IETF.RFC.`8446`.ProtocolVersion(rawValue: version))
        } catch {
            switch error {
            case .trailingData(let n): throw .trailingData(n)
            case .truncated, .lengthOverflow: throw .truncated
            }
        }
    }
}

extension IETF.RFC.`8446`.Extension.SupportedVersions.ServerHello: IETF.RFC.`8446`.Extension.Payload {
    static var extensionType: IETF.RFC.`8446`.ExtensionType { IETF.RFC.`8446`.Extension.SupportedVersions.extensionType }

    public var extensionData: IETF.RFC.`8446`.Extension.Data {
        IETF.RFC.`8446`.Extension.Data(self)
    }
}
