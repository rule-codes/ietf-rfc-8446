public import Binary

extension IETF.RFC.`8446`.Extension {

    @frozen public struct OidFilters: Hashable {

        public let filters: [Filter]

        public init(filters: [Filter]) throws(Error) {
            let blockLength = filters.reduce(0) { $0 + $1.encodedLength }
            guard blockLength <= 0xFFFD else {
                throw Error.filtersTooLong(blockLength)
            }
            self.filters = filters
        }
    }
}

extension IETF.RFC.`8446`.Extension.OidFilters {
    public static let extensionType: IETF.RFC.`8446`.ExtensionType = .oidFilters
}

extension IETF.RFC.`8446`.Extension.OidFilters: Binary.Serializable {
    public static func serialize<Buffer: RangeReplaceableCollection>(
        _ value: Self,
        into buffer: inout Buffer
    ) where Buffer.Element == Byte {
        let length = value.filters.reduce(0) { $0 + $1.encodedLength }
        UInt16(length).bytes(into: &buffer, endianness: .big)
        for filter in value.filters {
            Filter.serialize(filter, into: &buffer)
        }
    }

    public init<Bytes: Swift::Collection>(binary bytes: Bytes) throws(Error)
    where Bytes.Element == Byte {
        var reader = IETF.RFC.`8446`.Wire.Reader(Array(bytes))
        let filters: [Filter]
        do throws(IETF.RFC.`8446`.Wire.Error) {
            var sub = try reader.block16()
            filters = try sub.elements(minimumSize: 3) { cursor throws(IETF.RFC.`8446`.Wire.Error) in
                try IETF.RFC.`8446`.Extension.OidFilters.Filter(reading: &cursor)
            }
            try reader.expectEnd()
        } catch {
            switch error {
            case .trailingData(let n): throw .trailingData(n)
            case .truncated, .lengthOverflow: throw .truncated
            }
        }
        for filter in filters {
            _ = try Filter(
                certificateExtensionOID: filter.certificateExtensionOID,
                certificateExtensionValues: filter.certificateExtensionValues
            )
        }
        try self.init(
            filters: filters
        )
    }
}

extension IETF.RFC.`8446`.Extension.OidFilters: IETF.RFC.`8446`.Extension.Payload {
    public var extensionData: IETF.RFC.`8446`.Extension.Data {
        IETF.RFC.`8446`.Extension.Data(self)
    }
}
