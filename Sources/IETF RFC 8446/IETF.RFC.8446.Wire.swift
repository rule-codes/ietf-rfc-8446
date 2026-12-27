import Binary

extension IETF.RFC.`8446` {

    public enum Wire {}
}

extension IETF.RFC.`8446`.Wire {
    @inline(__always)
    static func slice(_ bytes: [Byte], from start: Int, count: Int) -> ArraySlice<Byte>? {
        let end = start &+ count
        guard start >= 0, start <= end, end <= bytes.count else { return nil }
        return bytes[start..<end]
    }
}
