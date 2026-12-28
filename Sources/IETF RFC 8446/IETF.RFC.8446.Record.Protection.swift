public import Binary
internal import CPU

public import struct Cardinal.Cardinal

extension IETF.RFC.`8446`.Record {

    public enum Protection {}
}

extension IETF.RFC.`8446`.Record.Protection {

    public static func nonce(
        writeIV: [Byte],
        sequenceNumber: UInt64
    ) throws(Error) -> [Byte] {
        unsafe CPU.Secret.mark(writeIV.span.bytes)
        guard writeIV.count >= 8 else {
            throw Error.writeIVTooShort(writeIV.count)
        }
        var nonce = writeIV
        let offset = writeIV.count - 8
        for index in 0..<8 {
            let shift = UInt64(56 - 8 * index)
            let byte = UInt8(truncatingIfNeeded: sequenceNumber >> shift)
            nonce[offset + index] = Byte(nonce[offset + index].underlying ^ byte)
        }
        return nonce
    }

    public static func additionalData(length: Cardinal) throws(Error) -> [Byte] {
        let length = Int(clamping: length)
        guard length <= IETF.RFC.`8446`.Record.Limits.maxCiphertextLength else {
            throw Error.ciphertextTooLarge(length)
        }
        var bytes: [Byte] = []
        bytes.reserveCapacity(IETF.RFC.`8446`.Record.Limits.headerSize)
        bytes.append(IETF.RFC.`8446`.ContentType.applicationData.byte)
        IETF.RFC.`8446`.ProtocolVersion.legacy.serialize(into: &bytes)
        IETF.RFC.`8446`.Wire.appendLength16(length, into: &bytes)
        return bytes
    }
}
