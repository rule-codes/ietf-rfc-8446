public import Binary

extension IETF.RFC.`8446`.Wire {

    public static func appendUInt24<Buffer: RangeReplaceableCollection>(
        _ value: UInt32,
        into buffer: inout Buffer
    ) where Buffer.Element == Byte {
        buffer.append(Byte(UInt8((value >> 16) & 0xFF)))
        buffer.append(Byte(UInt8((value >> 8) & 0xFF)))
        buffer.append(Byte(UInt8(value & 0xFF)))
    }

    static func extensionsBlockLength(_ extensions: [IETF.RFC.`8446`.Extension.Data]) -> Int {
        extensions.reduce(0) { $0 + 4 + $1.data.count }
    }

    static func appendVector8<Buffer: RangeReplaceableCollection>(
        _ bytes: [Byte],
        into buffer: inout Buffer
    ) where Buffer.Element == Byte {
        buffer.append(Byte(UInt8(bytes.count)))
        buffer.append(contentsOf: bytes)
    }

    static func appendVector16<Buffer: RangeReplaceableCollection>(
        _ bytes: [Byte],
        into buffer: inout Buffer
    ) where Buffer.Element == Byte {
        UInt16(bytes.count).bytes(into: &buffer, endianness: .big)
        buffer.append(contentsOf: bytes)
    }

    static func appendVector24<Buffer: RangeReplaceableCollection>(
        _ bytes: [Byte],
        into buffer: inout Buffer
    ) where Buffer.Element == Byte {
        appendUInt24(UInt32(bytes.count), into: &buffer)
        buffer.append(contentsOf: bytes)
    }

    static func appendUInt16List<Element: Binary.Serializable, Buffer: RangeReplaceableCollection>(
        _ elements: [Element],
        into buffer: inout Buffer
    ) where Buffer.Element == Byte {
        var block: [Byte] = []
        for element in elements {
            Element.serialize(element, into: &block)
        }
        appendVector16(block, into: &buffer)
    }

    static func appendExtensions<Buffer: RangeReplaceableCollection>(
        _ extensions: [IETF.RFC.`8446`.Extension.Data],
        into buffer: inout Buffer
    ) where Buffer.Element == Byte {
        var block: [Byte] = []
        for ext in extensions {
            IETF.RFC.`8446`.Extension.Data.serialize(ext, into: &block)
        }
        appendVector16(block, into: &buffer)
    }
}
