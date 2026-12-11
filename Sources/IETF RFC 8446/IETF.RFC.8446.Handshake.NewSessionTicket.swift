public import Binary

extension IETF.RFC.`8446`.Handshake {

    @frozen public struct NewSessionTicket: Sendable, Hashable {

        public let ticketLifetime: UInt32

        public let ticketAgeAdd: UInt32

        public let ticketNonce: [Byte]

        public let ticket: [Byte]

        public let extensions: [IETF.RFC.`8446`.Extension.Data]

        public init(
            ticketLifetime: UInt32,
            ticketAgeAdd: UInt32,
            ticketNonce: [Byte],
            ticket: [Byte],
            extensions: [IETF.RFC.`8446`.Extension.Data] = []
        ) throws(Error) {
            guard ticketNonce.count <= 0xFF else {
                throw Error.invalidNonceLength(ticketNonce.count)
            }
            guard (1...0xFFFF).contains(ticket.count) else {
                throw Error.invalidTicketLength(ticket.count)
            }
            let blockLength = IETF.RFC.`8446`.Wire.extensionsBlockLength(extensions)
            guard blockLength <= 0xFFFE else {
                throw Error.extensionsTooLong(blockLength)
            }
            self.ticketLifetime = ticketLifetime
            self.ticketAgeAdd = ticketAgeAdd
            self.ticketNonce = ticketNonce
            self.ticket = ticket
            self.extensions = extensions
        }

        init(
            __unchecked: Void,
            ticketLifetime: UInt32,
            ticketAgeAdd: UInt32,
            ticketNonce: [Byte],
            ticket: [Byte],
            extensions: [IETF.RFC.`8446`.Extension.Data]
        ) {
            self.ticketLifetime = ticketLifetime
            self.ticketAgeAdd = ticketAgeAdd
            self.ticketNonce = ticketNonce
            self.ticket = ticket
            self.extensions = extensions
        }
    }
}

extension IETF.RFC.`8446`.Handshake.NewSessionTicket {
    public static let handshakeType: IETF.RFC.`8446`.Handshake.MessageType = .newSessionTicket
}

extension IETF.RFC.`8446`.Handshake.NewSessionTicket: Binary.Serializable {
    public static func serialize<Buffer: RangeReplaceableCollection>(
        _ ticket: Self,
        into buffer: inout Buffer
    ) where Buffer.Element == Byte {
        buffer.append(contentsOf: ticket.ticketLifetime.bytes(endianness: .big))
        buffer.append(contentsOf: ticket.ticketAgeAdd.bytes(endianness: .big))
        IETF.RFC.`8446`.Wire.appendVector8(ticket.ticketNonce, into: &buffer)
        IETF.RFC.`8446`.Wire.appendVector16(ticket.ticket, into: &buffer)
        IETF.RFC.`8446`.Wire.appendExtensions(ticket.extensions, into: &buffer)
    }

    public init<Bytes: Swift::Collection>(binary bytes: Bytes) throws(Error)
    where Bytes.Element == Byte {
        var reader = IETF.RFC.`8446`.Wire.Reader(Array(bytes))
        do throws(IETF.RFC.`8446`.Wire.Error) {
            let lifetime = try reader.uint32()
            let ageAdd = try reader.uint32()
            let nonce = try reader.vector8()
            let ticket = try reader.vector16()
            let extensions = try reader.extensions()
            try reader.expectEnd()
            self.init(
                __unchecked: (),
                ticketLifetime: lifetime,
                ticketAgeAdd: ageAdd,
                ticketNonce: nonce,
                ticket: ticket,
                extensions: extensions
            )
        } catch {
            switch error {
            case .trailingData(let n): throw .trailingData(n)
            case .truncated, .lengthOverflow: throw .truncated
            }
        }
        self = try Self(ticketLifetime: ticketLifetime, ticketAgeAdd: ticketAgeAdd, ticketNonce: ticketNonce, ticket: ticket, extensions: extensions)
    }
}

extension IETF.RFC.`8446`.Handshake.NewSessionTicket: IETF.RFC.`8446`.Handshake.Payload {
    public var message: IETF.RFC.`8446`.Handshake.Message {
        IETF.RFC.`8446`.Handshake.Message(self)
    }
}
