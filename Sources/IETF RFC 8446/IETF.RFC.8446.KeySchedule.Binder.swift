extension IETF.RFC.`8446`.KeySchedule {

    /// Which kind of pre-shared key a binder key is derived for (RFC 8446, section 7.1).
    public enum Binder: Sendable, Hashable {
        /// A key established outside TLS: the label "ext binder".
        case external

        /// A key from an earlier connection's NewSessionTicket: the label "res binder".
        case resumption
    }
}

extension IETF.RFC.`8446`.KeySchedule.Binder {
    var label: String {
        switch self {
        case .external: IETF.RFC.`8446`.KeySchedule.Label.externalBinder
        case .resumption: IETF.RFC.`8446`.KeySchedule.Label.resumptionBinder
        }
    }
}
