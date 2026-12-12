#if (os(macOS) || os(Linux)) && !DEBUG
    import Benchmark
    import IETF_RFC_8446
    import Testing

    extension Allocations {
        @Test
        func `an extension's data is the one array it keeps`() {
            Self.record("IETF.RFC.`8446`.Extension.EarlyData.Ticket.extensionData", expected: 1) {
                Benchmark.consume(IETF.RFC.`8446`.Extension.EarlyData.Ticket(maxEarlyDataSize: 1).extensionData)
            }
            Self.record("IETF.RFC.`8446`.Extension.KeyShare.HelloRetryRequest.extensionData", expected: 1) {
                Benchmark.consume(IETF.RFC.`8446`.Extension.KeyShare.HelloRetryRequest(selectedGroup: .x25519).extensionData)
            }
            Self.record("IETF.RFC.`8446`.Extension.PreSharedKey.ServerHello.extensionData", expected: 1) {
                Benchmark.consume(IETF.RFC.`8446`.Extension.PreSharedKey.ServerHello(selectedIdentity: 1).extensionData)
            }
            Self.record("IETF.RFC.`8446`.Extension.SupportedVersions.ServerHello.extensionData", expected: 1) {
                Benchmark.consume(IETF.RFC.`8446`.Extension.SupportedVersions.ServerHello(selectedVersion: .tls1_3).extensionData)
            }
        }

        @Test
        func `a key update's message is the one array it keeps`() {
            Self.record("IETF.RFC.`8446`.Handshake.KeyUpdate.message", expected: 1) {
                Benchmark.consume(IETF.RFC.`8446`.Handshake.KeyUpdate(requestUpdate: .updateRequested).message)
            }
        }

        @Test
        func `a ticket serializes into a buffer with room without allocating`() {
            var buffer: [Byte] = []
            buffer.reserveCapacity(64)
            Self.record("IETF.RFC.`8446`.Extension.EarlyData.Ticket.serialize(_:into:)", expected: 0) {
                IETF.RFC.`8446`.Extension.EarlyData.Ticket.serialize(.init(maxEarlyDataSize: 1), into: &buffer)
                Benchmark.consume(buffer)
            }
        }

        @Test
        func `padding of a length is the one array it keeps`() {
            Self.record("IETF.RFC.`8446`.Extension.Padding.init(length:)", expected: 1) {
                do { Benchmark.consume(try IETF.RFC.`8446`.Extension.Padding(length: 1)) } catch {}
            }
        }

        @Test
        func `padding of zero bytes keeps them`() {
            Self.record("IETF.RFC.`8446`.Extension.Padding.init(padding:)", expected: 0) {
                do { Benchmark.consume(try IETF.RFC.`8446`.Extension.Padding(padding: [Byte(0)])) } catch {}
            }
        }

        @Test
        func `a label from text is the one array it keeps`() {
            Self.record("IETF.RFC.`8446`.KeySchedule.HkdfLabel.init(length:label:context:)", expected: 1) {
                do { Benchmark.consume(try IETF.RFC.`8446`.KeySchedule.HkdfLabel(length: 32, label: "derived", context: [])) } catch {}
            }
        }
    }
#endif
