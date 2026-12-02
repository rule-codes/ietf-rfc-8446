#if RFC8446StandardLibraryIntegration
    internal import Byte
    public import IETF_RFC_8446

    extension IETF.RFC.`8446`.Handshake.Message {

        @_disfavoredOverload
        public init(type: IETF.RFC.`8446`.Handshake.MessageType, body: [UInt8]) throws(Error) {
            try self.init(type: type, body: body.map(Byte.init(bitPattern:)))
        }
    }
#endif
