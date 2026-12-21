public import Binary

extension IETF.RFC.`8446`.Handshake {

    @frozen public struct ClientHello: Sendable, Hashable {

        public let legacyVersion: IETF.RFC.`8446`.ProtocolVersion

        public let random: [Byte]

        public let legacySessionID: [Byte]

        public let cipherSuites: [IETF.RFC.`8446`.CipherSuite]

        public let legacyCompressionMethods: [Byte]

        public let extensions: [IETF.RFC.`8446`.Extension.Data]

        public init(
            legacyVersion: IETF.RFC.`8446`.ProtocolVersion = .legacy,
            random: [Byte],
            legacySessionID: [Byte] = [],
            cipherSuites: [IETF.RFC.`8446`.CipherSuite],
            legacyCompressionMethods: [Byte] = [Byte(0)],
            extensions: [IETF.RFC.`8446`.Extension.Data]
        ) throws(Error) {
            guard random.count == 32 else {
                throw Error.invalidRandomLength(random.count)
            }
            guard legacySessionID.count <= 32 else {
                throw Error.invalidSessionIDLength(legacySessionID.count)
            }
            guard (1...32767).contains(cipherSuites.count) else {
                throw Error.invalidCipherSuiteCount(cipherSuites.count)
            }
            guard (1...0xFF).contains(legacyCompressionMethods.count) else {
                throw Error.invalidCompressionMethodsLength(legacyCompressionMethods.count)
            }
            let blockLength = IETF.RFC.`8446`.Wire.extensionsBlockLength(extensions)
            guard blockLength <= 0xFFFF else {
                throw Error.extensionsTooLong(blockLength)
            }
            self.legacyVersion = legacyVersion
            self.random = random
            self.legacySessionID = legacySessionID
            self.cipherSuites = cipherSuites
            self.legacyCompressionMethods = legacyCompressionMethods
            self.extensions = extensions
        }

        init(
            __unchecked: Void,
            legacyVersion: IETF.RFC.`8446`.ProtocolVersion,
            random: [Byte],
            legacySessionID: [Byte],
            cipherSuites: [IETF.RFC.`8446`.CipherSuite],
            legacyCompressionMethods: [Byte],
            extensions: [IETF.RFC.`8446`.Extension.Data]
        ) {
            self.legacyVersion = legacyVersion
            self.random = random
            self.legacySessionID = legacySessionID
            self.cipherSuites = cipherSuites
            self.legacyCompressionMethods = legacyCompressionMethods
            self.extensions = extensions
        }
    }
}

extension IETF.RFC.`8446`.Handshake.ClientHello {
    public static let handshakeType: IETF.RFC.`8446`.Handshake.MessageType = .clientHello
}

extension IETF.RFC.`8446`.Handshake.ClientHello: Binary.Serializable {
    public static func serialize<Buffer: RangeReplaceableCollection>(
        _ hello: Self,
        into buffer: inout Buffer
    ) where Buffer.Element == Byte {
        hello.legacyVersion.serialize(into: &buffer)
        buffer.append(contentsOf: hello.random)
        IETF.RFC.`8446`.Wire.appendVector8(hello.legacySessionID, into: &buffer)
        IETF.RFC.`8446`.Wire.appendUInt16List(hello.cipherSuites.map { $0.rawValue }, into: &buffer)
        IETF.RFC.`8446`.Wire.appendVector8(hello.legacyCompressionMethods, into: &buffer)
        IETF.RFC.`8446`.Wire.appendExtensions(hello.extensions, into: &buffer)
    }

    public init<Bytes: Swift::Collection>(binary bytes: Bytes) throws(Error)
    where Bytes.Element == Byte {
        var reader = IETF.RFC.`8446`.Wire.Reader(Array(bytes))
        let version: UInt16
        let random: [Byte]
        let sessionID: [Byte]
        let suites: [IETF.RFC.`8446`.CipherSuite]
        let compression: [Byte]
        let extensions: [IETF.RFC.`8446`.Extension.Data]
        do throws(IETF.RFC.`8446`.Wire.Error) {
            version = try reader.uint16()
            random = try reader.take(32)
            sessionID = try reader.vector8()
            suites = try reader.uint16List(IETF.RFC.`8446`.CipherSuite.init(rawValue:))
            compression = try reader.vector8()
            extensions = try reader.extensions()
            try reader.expectEnd()
        } catch {
            switch error {
            case .trailingData(let n): throw .trailingData(n)
            case .truncated, .lengthOverflow: throw .truncated
            }
        }
        try self.init(
            legacyVersion: IETF.RFC.`8446`.ProtocolVersion(rawValue: version),
            random: random,
            legacySessionID: sessionID,
            cipherSuites: suites,
            legacyCompressionMethods: compression,
            extensions: extensions
        )
    }
}

extension IETF.RFC.`8446`.Handshake.ClientHello: IETF.RFC.`8446`.Handshake.Payload {
    public var message: IETF.RFC.`8446`.Handshake.Message {
        IETF.RFC.`8446`.Handshake.Message(self)
    }
}
