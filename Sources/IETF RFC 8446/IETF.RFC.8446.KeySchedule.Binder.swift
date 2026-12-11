extension IETF.RFC.`8446`.KeySchedule {

    @frozen public enum Binder: Sendable, Hashable {
        case external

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
