extension IETF.RFC.`8446`.Wire {

    public enum Error: Swift::Error, Equatable {

        case truncated

        case trailingData(_ remaining: Int)
    }
}

extension IETF.RFC.`8446`.Wire.Error: Swift.Hashable {}
