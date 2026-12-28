public import Binary
internal import CPU

extension IETF.RFC.`8446`.KeySchedule {

    public static func extract(
        _ witness: Witness,
        salt: [Byte],
        ikm: [Byte]
    ) -> [Byte] {
        unsafe CPU.Secret.mark(salt.span.bytes)
        unsafe CPU.Secret.mark(ikm.span.bytes)
        let key = witness.extract(salt, ikm)
        unsafe CPU.Secret.mark(key.span.bytes)
        return key
    }

    public static func expandLabel(
        _ witness: Witness,
        secret: [Byte],
        label: some StringProtocol,
        context: [Byte],
        length: UInt16
    ) throws(HkdfLabel.Error) -> [Byte] {
        unsafe CPU.Secret.mark(secret.span.bytes)
        let key = try witness.expand(secret, HkdfLabel.bytes(length: length, label: label, context: context), Int(length))
        unsafe CPU.Secret.mark(key.span.bytes)
        return key
    }

    public static func deriveSecret(
        _ witness: Witness,
        secret: [Byte],
        label: some StringProtocol,
        transcriptHash: [Byte]
    ) throws(HkdfLabel.Error) -> [Byte] {
        try expandLabel(
            witness,
            secret: secret,
            label: label,
            context: transcriptHash,
            length: witness.hashLength
        )
    }

    public static func deriveSecret(
        _ witness: Witness,
        secret: [Byte],
        label: some StringProtocol,
        messages: [Byte]
    ) throws(HkdfLabel.Error) -> [Byte] {
        try deriveSecret(witness, secret: secret, label: label, transcriptHash: witness.hash(messages))
    }

    public static func zeros(_ witness: Witness) -> [Byte] {
        Array(repeating: Byte(0), count: Int(witness.hashLength))
    }
}
