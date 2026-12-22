extension IETF.RFC.`8446`.Handshake.CertificateVerify {

    @frozen public enum Error: Swift::Error, Equatable {

        case truncated

        case trailingData(_ remaining: Int)

        case signatureTooLong(_ count: Int)
    }
}

extension IETF.RFC.`8446`.Handshake.CertificateVerify.Error: CustomStringConvertible {
    public var description: String {
        switch self {
        case .truncated:
            return "TLS CertificateVerify truncated"

        case .trailingData(let remaining):
            return "TLS CertificateVerify has \(remaining) trailing bytes"

        case .signatureTooLong(let count):
            return "TLS CertificateVerify signature too long: \(count) bytes (max 65535)"
        }
    }
}

extension IETF.RFC.`8446`.Handshake.CertificateVerify.Error: Swift.Hashable {}
