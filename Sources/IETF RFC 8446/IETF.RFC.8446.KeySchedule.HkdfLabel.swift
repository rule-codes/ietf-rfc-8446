import Addition
public import Binary

extension IETF.RFC.`8446`.KeySchedule {

    @frozen public struct HkdfLabel: Hashable {

        public let length: UInt16

        public let label: [Byte]

        public let context: [Byte]

        public init(length: UInt16, label: [Byte], context: [Byte]) throws(Error) {
            guard (7...255).contains(label.count) else {
                throw .invalidLabelLength(label.count)
            }
            guard context.count <= 255 else {
                throw .invalidContextLength(context.count)
            }
            self.length = length
            self.label = label
            self.context = context
        }

        public init(length: UInt16, label: some StringProtocol, context: [Byte]) throws(Error) {
            var full: [Byte] = []
            full.reserveCapacity(Addition.saturating(Self.prefix.count, label.utf8.count))
            full.append(contentsOf: Self.prefix)
            full.append(contentsOf: label.utf8.lazy.map(Byte.init(bitPattern:)))
            try self.init(length: length, label: full, context: context)
        }
    }
}

extension IETF.RFC.`8446`.KeySchedule.HkdfLabel {
    static func bytes(length: UInt16, label: some StringProtocol, context: [Byte]) throws(Error) -> [Byte] {
        let count = Addition.saturating(prefix.count, label.utf8.count)
        guard (7...255).contains(count) else { throw .invalidLabelLength(count) }
        guard context.count <= 255 else { throw .invalidContextLength(context.count) }
        var bytes: [Byte] = []
        bytes.reserveCapacity(4 + count + context.count)
        length.bytes(into: &bytes, endianness: .big)
        bytes.append(Byte(UInt8(count)))
        bytes.append(contentsOf: prefix)
        bytes.append(contentsOf: label.utf8.lazy.map(Byte.init(bitPattern:)))
        bytes.append(Byte(UInt8(context.count)))
        bytes.append(contentsOf: context)
        return bytes
    }
}

extension IETF.RFC.`8446`.KeySchedule.HkdfLabel {
    public static let prefix: [Byte] = "tls13 ".utf8.map(Byte.init(bitPattern:))
}

extension IETF.RFC.`8446`.KeySchedule.HkdfLabel: Binary.Serializable {
    public static func serialize<Buffer: RangeReplaceableCollection>(
        _ value: Self,
        into buffer: inout Buffer
    ) where Buffer.Element == Byte {
        value.length.bytes(into: &buffer, endianness: .big)
        IETF.RFC.`8446`.Wire.appendVector8(value.label, into: &buffer)
        IETF.RFC.`8446`.Wire.appendVector8(value.context, into: &buffer)
    }

    public init<Bytes: Swift::Collection>(binary bytes: Bytes) throws(Error)
    where Bytes.Element == Byte {
        var reader = IETF.RFC.`8446`.Wire.Reader(Array(bytes))
        let length: UInt16
        let label: [Byte]
        let context: [Byte]
        do throws(IETF.RFC.`8446`.Wire.Error) {
            length = try reader.uint16()
            label = try reader.vector8()
            context = try reader.vector8()
            try reader.expectEnd()
        } catch {
            switch error {
            case .trailingData(let n): throw .trailingData(n)
            case .truncated: throw .truncated
            }
        }
        try self.init(length: length, label: label, context: context)
    }
}
