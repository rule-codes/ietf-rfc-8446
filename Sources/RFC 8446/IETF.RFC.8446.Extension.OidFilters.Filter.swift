public import Binary

extension IETF.RFC.`8446`.Extension.OidFilters {

    public struct Filter: Sendable, Hashable {

        public let certificateExtensionOID: [Byte]

        public let certificateExtensionValues: [Byte]

        public init(
            certificateExtensionOID: [Byte],
            certificateExtensionValues: [Byte]
        ) throws(IETF.RFC.`8446`.Extension.OidFilters.Error) {
            guard (1...0xFF).contains(certificateExtensionOID.count) else {
                throw .invalidOIDLength(certificateExtensionOID.count)
            }
            guard certificateExtensionValues.count <= 0xFFFF else {
                throw .valuesTooLong(certificateExtensionValues.count)
            }
            self.certificateExtensionOID = certificateExtensionOID
            self.certificateExtensionValues = certificateExtensionValues
        }

        init(__unchecked: Void, certificateExtensionOID: [Byte], certificateExtensionValues: [Byte]) {
            self.certificateExtensionOID = certificateExtensionOID
            self.certificateExtensionValues = certificateExtensionValues
        }
    }
}

extension IETF.RFC.`8446`.Extension.OidFilters.Filter: Binary.Serializable {
    public static func serialize<Buffer: RangeReplaceableCollection>(
        _ filter: Self,
        into buffer: inout Buffer
    ) where Buffer.Element == Byte {
        IETF.RFC.`8446`.Wire.appendVector8(filter.certificateExtensionOID, into: &buffer)
        IETF.RFC.`8446`.Wire.appendVector16(filter.certificateExtensionValues, into: &buffer)
    }
}

extension IETF.RFC.`8446`.Wire.Reader {

    mutating func oidFilter() throws(IETF.RFC.`8446`.Wire.Error) -> IETF.RFC.`8446`.Extension.OidFilters.Filter {
        let oid = try vector8()
        let values = try vector16()
        return IETF.RFC.`8446`.Extension.OidFilters.Filter(
            __unchecked: (),
            certificateExtensionOID: oid,
            certificateExtensionValues: values
        )
    }
}
