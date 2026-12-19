public import Binary

extension IETF.RFC.`8446`.KeySchedule {

    @frozen public struct Witness: Sendable {

        public let hashLength: UInt16

        public let hash: @Sendable ([Byte]) -> [Byte]

        public let extract: @Sendable (_ salt: [Byte], _ ikm: [Byte]) -> [Byte]

        public let expand: @Sendable (_ prk: [Byte], _ info: [Byte], _ length: Int) -> [Byte]

        public init(
            hashLength: UInt16,
            hash: @escaping @Sendable ([Byte]) -> [Byte],
            extract: @escaping @Sendable (_ salt: [Byte], _ ikm: [Byte]) -> [Byte],
            expand: @escaping @Sendable (_ prk: [Byte], _ info: [Byte], _ length: Int) -> [Byte]
        ) {
            self.hashLength = hashLength
            self.hash = hash
            self.extract = extract
            self.expand = expand
        }
    }
}
