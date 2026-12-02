#if RFC8446StandardLibraryIntegration
    internal import Byte
    public import IETF_RFC_8446

    extension IETF.RFC.`8446`.Record {

        @_disfavoredOverload
        public init(
            contentType: IETF.RFC.`8446`.ContentType,
            fragment: [UInt8]
        ) throws(IETF.RFC.`8446`.Record.Error) {
            try self.init(contentType: contentType, fragment: fragment.map(Byte.init(bitPattern:)))
        }
    }
#endif
