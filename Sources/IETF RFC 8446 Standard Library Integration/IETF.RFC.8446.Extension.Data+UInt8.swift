#if RFC8446StandardLibraryIntegration
    internal import Byte
    public import IETF_RFC_8446

    extension IETF.RFC.`8446`.Extension.Data {

        @_disfavoredOverload
        public init(type: IETF.RFC.`8446`.Extension.ExtensionType, data: [UInt8]) throws(Error) {
            try self.init(type: type, data: data.map(Byte.init(bitPattern:)))
        }
    }
#endif
