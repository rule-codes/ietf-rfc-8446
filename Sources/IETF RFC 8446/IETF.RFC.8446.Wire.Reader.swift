public import Binary

extension IETF.RFC.`8446`.Wire {

    public struct Reader {

        private let bytes: [Byte]

        private(set) var index: Int

        private let end: Int

        public init(_ bytes: [Byte]) {
            self.init(bytes, from: 0, to: bytes.count)
        }

        private init(_ bytes: [Byte], from index: Int, to end: Int) {
            self.bytes = bytes
            self.index = index
            self.end = end
        }
    }
}

extension IETF.RFC.`8446`.Wire.Reader {
    var remaining: Int { end - index }

    var isAtEnd: Bool { index >= end }

    mutating func byte() throws(IETF.RFC.`8446`.Wire.Error) -> UInt8 {
        guard index < end else { throw .truncated }
        defer { index += 1 }
        return bytes[index].underlying
    }

    mutating func uint16() throws(IETF.RFC.`8446`.Wire.Error) -> UInt16 {
        guard remaining >= 2,
            let value = UInt16(bytes: bytes[index..<index + 2], endianness: .big)
        else {
            index = end
            throw .truncated
        }
        index += 2
        return value
    }

    public mutating func uint24() throws(IETF.RFC.`8446`.Wire.Error) -> UInt32 {
        let a = try byte()
        let b = try byte()
        let c = try byte()
        return (UInt32(a) << 16) | (UInt32(b) << 8) | UInt32(c)
    }

    mutating func uint32() throws(IETF.RFC.`8446`.Wire.Error) -> UInt32 {
        guard remaining >= 4,
            let value = UInt32(bytes: bytes[index..<index + 4], endianness: .big)
        else {
            index = end
            throw .truncated
        }
        index += 4
        return value
    }

    mutating func take(_ count: Int) throws(IETF.RFC.`8446`.Wire.Error) -> [Byte] {
        guard count >= 0 else { throw .lengthOverflow }
        guard remaining >= count else { throw .truncated }
        let slice = bytes[index..<index + count]
        index += count
        return Array(slice)
    }

    mutating func vector8() throws(IETF.RFC.`8446`.Wire.Error) -> [Byte] {
        let count = Int(try byte())
        return try take(count)
    }

    mutating func vector16() throws(IETF.RFC.`8446`.Wire.Error) -> [Byte] {
        let count = Int(try uint16())
        return try take(count)
    }

    mutating func vector24() throws(IETF.RFC.`8446`.Wire.Error) -> [Byte] {
        let count = Int(try uint24())
        return try take(count)
    }

    mutating func block(_ count: Int) throws(IETF.RFC.`8446`.Wire.Error) -> Self {
        guard count >= 0 else { throw .lengthOverflow }
        guard remaining >= count else { throw .truncated }
        defer { index += count }
        return Self(bytes, from: index, to: index + count)
    }

    mutating func block8() throws(IETF.RFC.`8446`.Wire.Error) -> Self {
        try block(Int(try byte()))
    }

    mutating func block16() throws(IETF.RFC.`8446`.Wire.Error) -> Self {
        try block(Int(try uint16()))
    }

    mutating func block24() throws(IETF.RFC.`8446`.Wire.Error) -> Self {
        try block(Int(try uint24()))
    }

    mutating func uint16List<Value>(
        _ value: (UInt16) -> Value
    ) throws(IETF.RFC.`8446`.Wire.Error) -> [Value] {
        var sub = try block16()
        return try sub.elements(minimumSize: 2) { cursor throws(IETF.RFC.`8446`.Wire.Error) in
            value(try cursor.uint16())
        }
    }

    mutating func extensions() throws(IETF.RFC.`8446`.Wire.Error) -> [IETF.RFC.`8446`.Extension.Data] {
        var sub = try block16()
        return try sub.elements(minimumSize: 4) { cursor throws(IETF.RFC.`8446`.Wire.Error) in
            try IETF.RFC.`8446`.Extension.Data(reading: &cursor)
        }
    }

    mutating func elements<Element>(
        minimumSize: Int,
        _ read: (inout Self) throws(IETF.RFC.`8446`.Wire.Error) -> Element
    ) throws(IETF.RFC.`8446`.Wire.Error) -> [Element] {
        var result: [Element] = []
        result.reserveCapacity(remaining / minimumSize)
        while !isAtEnd {
            result.append(try read(&self))
        }
        return result
    }

    func expectEnd() throws(IETF.RFC.`8446`.Wire.Error) {
        guard isAtEnd else { throw .trailingData(remaining) }
    }
}

extension IETF.RFC.`8446`.Wire.Reader: Swift.Sendable {}
extension IETF.RFC.`8446`.Wire.Reader: Swift.Equatable {}
extension IETF.RFC.`8446`.Wire.Reader: Swift.Hashable {}
