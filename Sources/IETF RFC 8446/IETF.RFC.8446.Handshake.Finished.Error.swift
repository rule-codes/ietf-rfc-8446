extension IETF.RFC.`8446`.Handshake.Finished {

    @frozen public enum Error: Swift::Error, Equatable {

        case verifyDataTooLong(_ count: Int)
    }
}

extension IETF.RFC.`8446`.Handshake.Finished.Error: CustomStringConvertible {
    public var description: String {
        switch self {
        case .verifyDataTooLong(let count):
            return "TLS Finished verify_data too long: \(count) bytes (max 16777215)"
        }
    }
}

extension IETF.RFC.`8446`.Handshake.Finished.Error: Swift.Hashable {}
