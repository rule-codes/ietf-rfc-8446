import Binary
import Testing

@testable import IETF_RFC_8446

enum `IETF.RFC.8446.KeySchedule Tests` {}

extension `IETF.RFC.8446.KeySchedule Tests` {
    @Suite struct Labels {
        @Test
        func `derived label matches logged info`() throws {
            let label = try IETF.RFC.`8446`.KeySchedule.HkdfLabel(
                length: 32,
                label: IETF.RFC.`8446`.KeySchedule.Label.derived,
                context: RFC8448.emptyHash
            )
            #expect(label.bytes == RFC8448.derivedInfo)
            #expect(label.label == IETF.RFC.`8446`.KeySchedule.HkdfLabel.prefix + hex("64 65 72 69 76 65 64"))
        }

        @Test
        func `c hs traffic label matches logged info`() throws {
            let label = try IETF.RFC.`8446`.KeySchedule.HkdfLabel(
                length: 32,
                label: IETF.RFC.`8446`.KeySchedule.Label.clientHandshakeTraffic,
                context: RFC8448.handshakeTranscriptHash
            )
            #expect(label.bytes == RFC8448.clientHandshakeTrafficInfo)
        }

        @Test
        func `key label matches logged info`() throws {
            let label = try IETF.RFC.`8446`.KeySchedule.HkdfLabel(length: 16, label: IETF.RFC.`8446`.KeySchedule.Label.key, context: [])
            #expect(label.bytes == RFC8448.keyInfo)
        }

        @Test
        func `iv label matches logged info`() throws {
            let label = try IETF.RFC.`8446`.KeySchedule.HkdfLabel(length: 12, label: IETF.RFC.`8446`.KeySchedule.Label.iv, context: [])
            #expect(label.bytes == RFC8448.ivInfo)
        }

        @Test
        func `finished label matches logged info`() throws {
            let label = try IETF.RFC.`8446`.KeySchedule.HkdfLabel(length: 32, label: IETF.RFC.`8446`.KeySchedule.Label.finished, context: [])
            #expect(label.bytes == RFC8448.finishedInfo)
        }

        @Test
        func `init rejects a label outside 7 to 255 bytes`() {
            #expect(throws: IETF.RFC.`8446`.KeySchedule.HkdfLabel.Error.invalidLabelLength(6)) {
                _ = try IETF.RFC.`8446`.KeySchedule.HkdfLabel(length: 32, label: IETF.RFC.`8446`.KeySchedule.HkdfLabel.prefix, context: [])
            }
            #expect(throws: IETF.RFC.`8446`.KeySchedule.HkdfLabel.Error.invalidLabelLength(256)) {
                _ = try IETF.RFC.`8446`.KeySchedule.HkdfLabel(
                    length: 32,
                    label: String(repeating: "a", count: 250),
                    context: []
                )
            }
        }

        @Test
        func `init rejects a context over 255 bytes`() {
            #expect(throws: IETF.RFC.`8446`.KeySchedule.HkdfLabel.Error.invalidContextLength(256)) {
                _ = try IETF.RFC.`8446`.KeySchedule.HkdfLabel(
                    length: 32,
                    label: IETF.RFC.`8446`.KeySchedule.Label.key,
                    context: [Byte](repeating: Byte(0), count: 256)
                )
            }
        }

        @Test
        func `parse rejects a label shorter than 7 bytes`() {
            #expect(throws: IETF.RFC.`8446`.KeySchedule.HkdfLabel.Error.invalidLabelLength(0)) {
                _ = try IETF.RFC.`8446`.KeySchedule.HkdfLabel(binary: [Byte(0), Byte(32), Byte(0), Byte(0)])
            }
        }

        @Test
        func `HkdfLabel round-trips through parse`() throws {
            let label = try IETF.RFC.`8446`.KeySchedule.HkdfLabel(binary: RFC8448.derivedInfo)
            #expect(label.length == 32)
            #expect(label.context == RFC8448.emptyHash)
            #expect(label.bytes == RFC8448.derivedInfo)
        }
    }

    @Suite struct Derivation {

        var witness: IETF.RFC.`8446`.KeySchedule.Witness { IETF.RFC.`8446`.KeySchedule.Witness.sha256 }

        @Test
        func `transcript hash of ClientHello and ServerHello`() {
            var transcript = IETF.RFC.`8446`.KeySchedule.Transcript()
            transcript.append(RFC8448.clientHello)
            transcript.append(RFC8448.serverHello)
            #expect(transcript.hash(using: witness) == RFC8448.handshakeTranscriptHash)
        }

        @Test

        func `early, handshake and masterSecret stages`() throws {
            let early = IETF.RFC.`8446`.KeySchedule.earlySecret(witness)
            #expect(early == RFC8448.earlySecret)

            let derived1 = try IETF.RFC.`8446`.KeySchedule.derivedSecret(witness, secret: early)
            #expect(derived1 == RFC8448.derivedForHandshake)

            let handshake = IETF.RFC.`8446`.KeySchedule.handshakeSecret(
                witness,
                previousDerived: derived1,
                sharedSecret: RFC8448.ecdheSharedSecret
            )
            #expect(handshake == RFC8448.handshakeSecret)

            let derived2 = try IETF.RFC.`8446`.KeySchedule.derivedSecret(witness, secret: handshake)
            #expect(derived2 == RFC8448.derivedForMasterSecret)

            let masterSecret = IETF.RFC.`8446`.KeySchedule.masterSecret(witness, previousDerived: derived2)
            #expect(masterSecret == RFC8448.masterSecret)
        }

        @Test
        func `handshake traffic secrets and write keys`() throws {
            let early = IETF.RFC.`8446`.KeySchedule.earlySecret(witness)
            let derived1 = try IETF.RFC.`8446`.KeySchedule.derivedSecret(witness, secret: early)
            let handshake = IETF.RFC.`8446`.KeySchedule.handshakeSecret(
                witness,
                previousDerived: derived1,
                sharedSecret: RFC8448.ecdheSharedSecret
            )

            var transcript = IETF.RFC.`8446`.KeySchedule.Transcript()
            transcript.append(RFC8448.clientHello)
            transcript.append(RFC8448.serverHello)
            let hash = transcript.hash(using: witness)

            let clientHS = try IETF.RFC.`8446`.KeySchedule.clientHandshakeTrafficSecret(
                witness,
                handshakeSecret: handshake,
                transcriptHash: hash
            )
            #expect(clientHS == RFC8448.clientHandshakeTraffic)

            let serverHS = try IETF.RFC.`8446`.KeySchedule.serverHandshakeTrafficSecret(
                witness,
                handshakeSecret: handshake,
                transcriptHash: hash
            )
            #expect(serverHS == RFC8448.serverHandshakeTraffic)

            #expect(
                try IETF.RFC.`8446`.KeySchedule.writeKey(witness, secret: serverHS, keyLength: 16)
                    == RFC8448.serverHandshakeWriteKey
            )
            #expect(
                try IETF.RFC.`8446`.KeySchedule.writeIV(witness, secret: serverHS, ivLength: 12)
                    == RFC8448.serverHandshakeWriteIV
            )
        }

        @Test
        func `server Finished key and verify_data`() throws {
            let early = IETF.RFC.`8446`.KeySchedule.earlySecret(witness)
            let derived1 = try IETF.RFC.`8446`.KeySchedule.derivedSecret(witness, secret: early)
            let handshake = IETF.RFC.`8446`.KeySchedule.handshakeSecret(
                witness,
                previousDerived: derived1,
                sharedSecret: RFC8448.ecdheSharedSecret
            )
            var chSH = IETF.RFC.`8446`.KeySchedule.Transcript()
            chSH.append(RFC8448.clientHello)
            chSH.append(RFC8448.serverHello)
            let serverHS = try IETF.RFC.`8446`.KeySchedule.serverHandshakeTrafficSecret(
                witness,
                handshakeSecret: handshake,
                transcriptHash: chSH.hash(using: witness)
            )

            let finishedKey = try IETF.RFC.`8446`.KeySchedule.finishedKey(witness, baseKey: serverHS)
            #expect(finishedKey == RFC8448.serverFinishedKey)

            var transcript = IETF.RFC.`8446`.KeySchedule.Transcript()
            transcript.append(RFC8448.clientHello)
            transcript.append(RFC8448.serverHello)
            transcript.append(RFC8448.encryptedExtensions)
            transcript.append(RFC8448.certificate)
            transcript.append(RFC8448.certificateVerify)

            let verifyData = IETF.RFC.`8446`.KeySchedule.finishedVerifyData(
                witness,
                finishedKey: finishedKey,
                transcriptHash: transcript.hash(using: witness)
            )
            #expect(verifyData == RFC8448.serverFinishedVerifyData)

            let message = try IETF.RFC.`8446`.Handshake.Message(binary: RFC8448.serverFinished)
            let finished = try IETF.RFC.`8446`.Handshake.Finished(binary: message.body)
            #expect(verifyData == finished.verifyData)
        }

        @Test
        func `application traffic secrets and write keys`() throws {
            let early = IETF.RFC.`8446`.KeySchedule.earlySecret(witness)
            let derived1 = try IETF.RFC.`8446`.KeySchedule.derivedSecret(witness, secret: early)
            let handshake = IETF.RFC.`8446`.KeySchedule.handshakeSecret(
                witness,
                previousDerived: derived1,
                sharedSecret: RFC8448.ecdheSharedSecret
            )
            let derived2 = try IETF.RFC.`8446`.KeySchedule.derivedSecret(witness, secret: handshake)

            let masterSecret = IETF.RFC.`8446`.KeySchedule.masterSecret(witness, previousDerived: derived2)

            var transcript = IETF.RFC.`8446`.KeySchedule.Transcript()
            transcript.append(RFC8448.clientHello)
            transcript.append(RFC8448.serverHello)
            transcript.append(RFC8448.encryptedExtensions)
            transcript.append(RFC8448.certificate)
            transcript.append(RFC8448.certificateVerify)
            transcript.append(RFC8448.serverFinished)
            let hash = transcript.hash(using: witness)

            let clientAP = try IETF.RFC.`8446`.KeySchedule.clientApplicationTrafficSecret0(
                witness,
                masterSecret: masterSecret,
                transcriptHash: hash
            )
            #expect(clientAP == RFC8448.clientApplicationTraffic)

            let serverAP = try IETF.RFC.`8446`.KeySchedule.serverApplicationTrafficSecret0(
                witness,
                masterSecret: masterSecret,
                transcriptHash: hash
            )
            #expect(serverAP == RFC8448.serverApplicationTraffic)

            let exporter = try IETF.RFC.`8446`.KeySchedule.exporterMasterSecret(
                witness,
                masterSecret: masterSecret,
                transcriptHash: hash
            )
            #expect(exporter == RFC8448.exporterMasterSecret)

            #expect(
                try IETF.RFC.`8446`.KeySchedule.writeKey(witness, secret: serverAP, keyLength: 16)
                    == RFC8448.serverApplicationWriteKey
            )
            #expect(
                try IETF.RFC.`8446`.KeySchedule.writeIV(witness, secret: serverAP, ivLength: 12)
                    == RFC8448.serverApplicationWriteIV
            )
        }

        @Test

        func `client Finished and resumptionMasterSecret`() throws {
            let early = IETF.RFC.`8446`.KeySchedule.earlySecret(witness)
            let derived1 = try IETF.RFC.`8446`.KeySchedule.derivedSecret(witness, secret: early)
            let handshake = IETF.RFC.`8446`.KeySchedule.handshakeSecret(
                witness,
                previousDerived: derived1,
                sharedSecret: RFC8448.ecdheSharedSecret
            )
            let derived2 = try IETF.RFC.`8446`.KeySchedule.derivedSecret(witness, secret: handshake)

            let masterSecret = IETF.RFC.`8446`.KeySchedule.masterSecret(witness, previousDerived: derived2)

            var chSH = IETF.RFC.`8446`.KeySchedule.Transcript()
            chSH.append(RFC8448.clientHello)
            chSH.append(RFC8448.serverHello)
            let clientHS = try IETF.RFC.`8446`.KeySchedule.clientHandshakeTrafficSecret(
                witness,
                handshakeSecret: handshake,
                transcriptHash: chSH.hash(using: witness)
            )

            var throughServerFinished = IETF.RFC.`8446`.KeySchedule.Transcript()
            throughServerFinished.append(RFC8448.clientHello)
            throughServerFinished.append(RFC8448.serverHello)
            throughServerFinished.append(RFC8448.encryptedExtensions)
            throughServerFinished.append(RFC8448.certificate)
            throughServerFinished.append(RFC8448.certificateVerify)
            throughServerFinished.append(RFC8448.serverFinished)
            let hashThroughServerFinished = throughServerFinished.hash(using: witness)

            let clientFinishedKey = try IETF.RFC.`8446`.KeySchedule.finishedKey(witness, baseKey: clientHS)
            #expect(clientFinishedKey == RFC8448.clientFinishedKey)

            let clientVerify = IETF.RFC.`8446`.KeySchedule.finishedVerifyData(
                witness,
                finishedKey: clientFinishedKey,
                transcriptHash: hashThroughServerFinished
            )
            #expect(clientVerify == RFC8448.clientFinishedVerifyData)

            var throughClientFinished = throughServerFinished
            throughClientFinished.append(RFC8448.clientFinished)
            let resumption = try IETF.RFC.`8446`.KeySchedule.resumptionMasterSecret(
                witness,
                masterSecret: masterSecret,
                transcriptHash: throughClientFinished.hash(using: witness)
            )
            #expect(resumption == RFC8448.resumptionMasterSecret)
        }

        @Test
        func `resumption PSK, its early secret and its binder key`() throws {
            let psk = try IETF.RFC.`8446`.KeySchedule.resumptionPSK(
                witness,
                resumptionMasterSecret: RFC8448.resumptionMasterSecret,
                ticketNonce: [Byte(0), Byte(0)]
            )
            #expect(psk == RFC8448.resumptionPSK)

            let early = IETF.RFC.`8446`.KeySchedule.earlySecret(witness, psk: psk)
            #expect(early == RFC8448.resumedEarlySecret)

            #expect(
                try IETF.RFC.`8446`.KeySchedule.binderKey(witness, earlySecret: early, binder: .resumption)
                    == RFC8448.resumptionBinderKey
            )
            #expect(
                try IETF.RFC.`8446`.KeySchedule.binderKey(witness, earlySecret: early, binder: .external)
                    == hex("ce30064fe130ccc35799d808397cadddc95f09730c23b65ff659bb16202f51aa")
            )
        }

        @Test
        func `early secrets hash the ClientHello they are given`() throws {
            let clientHello = [Byte(1), Byte(2), Byte(3)]
            #expect(
                try IETF.RFC.`8446`.KeySchedule.clientEarlyTrafficSecret(
                    witness,
                    earlySecret: RFC8448.resumedEarlySecret,
                    clientHello: clientHello
                ) == hex("8339b1415890a7d3cc91aca99e72c483d883c448d7ca0faa9b8bd6c583287ad8")
            )
            #expect(
                try IETF.RFC.`8446`.KeySchedule.earlyExporterMasterSecret(
                    witness,
                    earlySecret: RFC8448.resumedEarlySecret,
                    clientHello: clientHello
                ) == hex("6912785507fed66485de0e7e7b865d834398e3461afa4361781bc68faff9eb7e")
            )
        }

        @Test
        func `a key update derives the next application traffic secret`() throws {
            #expect(
                try IETF.RFC.`8446`.KeySchedule.nextApplicationTrafficSecret(witness, secret: RFC8448.clientApplicationTraffic)
                    == hex("fcdfcc72725aaee48bf64e4fd8b749cdbdbab39d90da0b26e2245ca6ea167207")
            )
        }

        @Test
        func `a transcript of messages holds the bytes appended one by one`() throws {
            let clientHello = try IETF.RFC.`8446`.Handshake.Message(binary: RFC8448.clientHello)
            var transcript = IETF.RFC.`8446`.KeySchedule.Transcript()
            transcript.append(clientHello)
            transcript.append(RFC8448.serverHello)
            #expect(transcript == IETF.RFC.`8446`.KeySchedule.Transcript(messages: RFC8448.clientHello + RFC8448.serverHello))
        }
    }
}
