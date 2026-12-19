public import Binary

extension IETF.RFC.`8446` {

    @frozen public struct Alert: Sendable, Hashable, Codable {

        public let level: Level

        public let alertDescription: Description

        public init(level: Level, description: Description) {
            self.level = level
            self.alertDescription = description
        }
    }
}

extension IETF.RFC.`8446`.Alert: Binary.Serializable {
    public static func serialize<Buffer: RangeReplaceableCollection>(
        _ alert: Self,
        into buffer: inout Buffer
    ) where Buffer.Element == Byte {

        buffer.append(alert.level.byte)
        buffer.append(alert.alertDescription.byte)
    }

    public init<Bytes: Swift::Collection>(binary bytes: Bytes) throws(Error)
    where Bytes.Element == Byte {
        var reader = IETF.RFC.`8446`.Wire.Reader(Array(bytes))
        let level: UInt8
        let description: UInt8
        do throws(IETF.RFC.`8446`.Wire.Error) {
            level = try reader.byte()
            description = try reader.byte()
        } catch {
            throw .truncated
        }
        guard reader.isAtEnd else { throw .trailingData(reader.remaining) }
        guard level == Level.warning.rawValue || level == Level.fatal.rawValue else {
            throw .unknownLevel(level)
        }
        self.init(
            level: Level(rawValue: level),
            description: Description(rawValue: description)
        )
    }
}

extension IETF.RFC.`8446`.Alert {

    public static func fatal(_ description: Description) -> Self {
        Self(level: .fatal, description: description)
    }

    public static func warning(_ description: Description) -> Self {
        Self(level: .warning, description: description)
    }

    public static var closeNotify: Self {
        Self(level: .warning, description: .closeNotify)
    }
}
