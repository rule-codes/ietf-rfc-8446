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
    var remaining: Int { end &- index }

    var isAtEnd: Bool { index >= end }

    mutating func byte() throws(IETF.RFC.`8446`.Wire.Error) -> UInt8 {
        let first = index
        guard first >= 0, first < end, first < bytes.count else { throw .truncated }
        index = first &+ 1
        return bytes[first].underlying
    }

    mutating func uint16() throws(IETF.RFC.`8446`.Wire.Error) -> UInt16 {
        let first = index
        let last = first &+ 1
        guard first >= 0, first < last, last < end, last < bytes.count else { throw .truncated }
        index = last &+ 1
        return (UInt16(bytes[first].underlying) << 8) | UInt16(bytes[last].underlying)
    }

    public mutating func uint24() throws(IETF.RFC.`8446`.Wire.Error) -> UInt32 {
        let a = try byte()
        let b = try byte()
        let c = try byte()
        return (UInt32(a) << 16) | (UInt32(b) << 8) | UInt32(c)
    }

    mutating func uint32() throws(IETF.RFC.`8446`.Wire.Error) -> UInt32 {
        let high = try uint16()
        let low = try uint16()
        return (UInt32(high) << 16) | UInt32(low)
    }

    mutating func take(_ count: Int) throws(IETF.RFC.`8446`.Wire.Error) -> [Byte] {
        let first = index
        let next = first &+ count
        guard first >= 0, first <= next, next <= end, next <= bytes.count else { throw .truncated }
        index = next
        return Array(bytes[first..<next])
    }

    mutating func vector8() throws(IETF.RFC.`8446`.Wire.Error) -> [Byte] {
        try take(Int(try byte()))
    }

    mutating func vector16() throws(IETF.RFC.`8446`.Wire.Error) -> [Byte] {
        try take(Int(try uint16()))
    }

    mutating func vector24() throws(IETF.RFC.`8446`.Wire.Error) -> [Byte] {
        try take(Int(try uint24()))
    }

    mutating func block(_ count: Int) throws(IETF.RFC.`8446`.Wire.Error) -> Self {
        let first = index
        let next = first &+ count
        guard first <= next, next <= end else { throw .truncated }
        index = next
        return Self(bytes, from: first, to: next)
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
