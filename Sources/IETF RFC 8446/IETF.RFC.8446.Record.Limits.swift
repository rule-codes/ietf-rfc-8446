extension IETF.RFC.`8446`.Record {

    @frozen public enum Limits {}
}

extension IETF.RFC.`8446`.Record.Limits {
    public static let maxPlaintextLength = 16384

    public static let maxCiphertextLength = 16384 + 256

    public static let headerSize = 5
}
