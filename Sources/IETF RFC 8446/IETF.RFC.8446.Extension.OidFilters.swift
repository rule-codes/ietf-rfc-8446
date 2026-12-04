public import Binary

extension IETF.RFC.`8446`.Extension {

    public struct OidFilters: Sendable, Hashable {

        public let filters: [Filter]

        public init(filters: [Filter]) throws(Error) {
            let blockLength = filters.reduce(0) {
                $0 + 1 + $1.certificateExtensionOID.count + 2 + $1.certificateExtensionValues.count
            }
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
        var block: [Byte] = []
        for filter in value.filters {
            Filter.serialize(filter, into: &block)
        }
        IETF.RFC.`8446`.Wire.appendVector16(block, into: &buffer)
    }

    public init<Bytes: Swift::Collection>(binary bytes: Bytes) throws(Error)
    where Bytes.Element == Byte {
        var reader = IETF.RFC.`8446`.Wire.Reader(Array(bytes))
        var filters: [Filter] = []
        do throws(IETF.RFC.`8446`.Wire.Error) {
            let block = try reader.vector16()
            var sub = IETF.RFC.`8446`.Wire.Reader(block)
            while !sub.isAtEnd {
                filters.append(try IETF.RFC.`8446`.Extension.OidFilters.Filter(reading: &sub))
            }
            try reader.expectEnd()
        } catch {
            switch error {
            case .trailingData(let n): throw .trailingData(n)
            case .truncated, .lengthOverflow: throw .truncated
            }
        }
        try self.init(
            filters: filters.map { filter throws(Error) in
                try Filter(
                    certificateExtensionOID: filter.certificateExtensionOID,
                    certificateExtensionValues: filter.certificateExtensionValues
                )
            }
        )
    }
}

extension IETF.RFC.`8446`.Extension.OidFilters: IETF.RFC.`8446`.Extension.Payload {
    public var extensionData: IETF.RFC.`8446`.Extension.Data {
        IETF.RFC.`8446`.Extension.Data(self)
    }
}
