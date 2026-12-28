import Testing

enum ACVP {

    static let repository = "https://github.com/usnistgov/ACVP-Server"
    static let commit = "3adf0837732eab0f801b387692b2db2166687208"
    static let licence = "the notice of NIST, the source, with a copy in Fixtures/ACVP LICENSE"

    enum Hash: Sendable {
        case sha256
        case sha384
    }

    struct Schedule: Sendable, CustomTestStringConvertible {
        let id: Int
        let hash: Hash
        let psk: String?
        let sharedSecret: String?
        let clientHello: String
        let serverHello: String
        let serverFinished: String
        let clientFinished: String
        let clientEarlyTraffic: String
        let earlyExporter: String
        let clientHandshakeTraffic: String
        let serverHandshakeTraffic: String
        let clientApplicationTraffic: String
        let serverApplicationTraffic: String
        let exporter: String
        let resumption: String

        var testDescription: String { "\(id)" }
    }
}
