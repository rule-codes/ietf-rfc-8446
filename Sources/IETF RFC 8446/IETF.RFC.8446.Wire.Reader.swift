internal import Binary

extension IETF.RFC.`8446`.Wire {

    struct Reader {

        private let bytes: [Byte]

        private(set) var index: Int

        init(_ bytes: [Byte]) {
            self.bytes = bytes
            self.index = 0
        }
    }
}

extension IETF.RFC.`8446`.Wire.Reader {
    var remaining: Int { bytes.count - index }

    var isAtEnd: Bool { index >= bytes.count }

    mutating func byte() throws(IETF.RFC.`8446`.Wire.Error) -> UInt8 {
        guard index < bytes.count else { throw .truncated }
        defer { index += 1 }
        return bytes[index].underlying
    }

    mutating func uint16() throws(IETF.RFC.`8446`.Wire.Error) -> UInt16 {
        let hi = try byte()
        let lo = try byte()
        return (UInt16(hi) << 8) | UInt16(lo)
    }

    mutating func uint24() throws(IETF.RFC.`8446`.Wire.Error) -> Int {
        let a = try byte()
        let b = try byte()
        let c = try byte()
        return (Int(a) << 16) | (Int(b) << 8) | Int(c)
    }

    mutating func uint32() throws(IETF.RFC.`8446`.Wire.Error) -> UInt32 {
        let a = try byte()
        let b = try byte()
        let c = try byte()
        let d = try byte()
        return (UInt32(a) << 24) | (UInt32(b) << 16) | (UInt32(c) << 8) | UInt32(d)
    }

    mutating func take(_ count: Int) throws(IETF.RFC.`8446`.Wire.Error) -> [Byte] {
        guard count >= 0 else { throw .lengthOverflow }
        guard remaining >= count else { throw .truncated }
        let slice = bytes[index..<index + count]
        index += count
        return Array(slice)
    }

    mutating func rest() -> [Byte] {
        let slice = bytes[index..<bytes.count]
        index = bytes.count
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
        let count = try uint24()
        return try take(count)
    }

    mutating func uint16List() throws(IETF.RFC.`8446`.Wire.Error) -> [UInt16] {
        let block = try vector16()
        var sub = IETF.RFC.`8446`.Wire.Reader(block)
        return try sub.elements(minimumSize: 2) { cursor throws(IETF.RFC.`8446`.Wire.Error) in
            try cursor.uint16()
        }
    }

    mutating func extensions() throws(IETF.RFC.`8446`.Wire.Error) -> [IETF.RFC.`8446`.Extension.Data] {
        let block = try vector16()
        var sub = IETF.RFC.`8446`.Wire.Reader(block)
        return try sub.elements(minimumSize: 4) { cursor throws(IETF.RFC.`8446`.Wire.Error) in
            try IETF.RFC.`8446`.Extension.Data(reading: &cursor)
        }
    }

    /// Reads elements until the reader is at its end.
    ///
    /// `minimumSize` is the fewest bytes one element takes on the wire, so
    /// `remaining / minimumSize` bounds the element count from above.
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
