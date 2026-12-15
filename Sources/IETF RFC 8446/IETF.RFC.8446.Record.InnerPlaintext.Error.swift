extension IETF.RFC.`8446`.Record.InnerPlaintext {

    @frozen public enum Error: Swift::Error, Sendable, Equatable {

        case contentTooLarge(_ size: Int)

        case tooLarge(_ size: Int)

        case negativePadding(_ padding: Int)

        case missingContentType

        case emptyContent(_ type: IETF.RFC.`8446`.ContentType)
    }
}

extension IETF.RFC.`8446`.Record.InnerPlaintext.Error: CustomStringConvertible {
    public var description: String {
        switch self {
        case .contentTooLarge(let size):
            return "TLSInnerPlaintext content too large: \(size) bytes (max 16384)"

        case .tooLarge(let size):
            return "TLSInnerPlaintext too large: \(size) bytes (max 16385)"

        case .negativePadding(let padding):
            return "TLSInnerPlaintext padding negative: \(padding)"

        case .missingContentType:
            return "TLSInnerPlaintext has no non-zero content type"

        case .emptyContent(let type):
            return "TLSInnerPlaintext of type \(type) has empty content"
        }
    }
}
