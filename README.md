# ietf-rfc-8446

An independent implementation of IETF RFC 8446. Not affiliated with, endorsed by or certified by the IETF.

Use this package when you build or parse TLS 1.3 wire structures, or derive TLS 1.3 secrets, and bring your own cryptography.

Class: standard.

Licence: AGPL 3.0 only, or the [commercial licence](https://rule.codes/licence), from €2,000 a year.

## Install

- `.package(url: "https://github.com/rule-codes/ietf-rfc-8446", branch: "main")`
- `.product(name: "IETF RFC 8446", package: "ietf-rfc-8446")`
- `.product(name: "IETF RFC 8446 Standard Library Integration", package: "ietf-rfc-8446")`

Module `Either` here has the same name as the one of pointfreeco/swift-prelude; to use both, write:

`.product(name: "Either", package: "swift-prelude", moduleAliases: ["Either": "PointFreeEither"])`

Module `Tagged` here has the same name as the one of pointfreeco/swift-tagged; to use both, write:

`.product(name: "Tagged", package: "swift-tagged", moduleAliases: ["Tagged": "PointFreeTagged"])`

## Products

- `IETF RFC 8446` (library)
- `IETF RFC 8446 Standard Library Integration` (library)

## Traits

- `Byte`

## Platforms

- macOS 27
- iOS 27
- tvOS 27
- watchOS 27
- visionOS 27

## Interface

### IETF_RFC_8446

- `IETF.RFC.8446` (enum)
- `IETF.RFC.8446.Alert` (struct)
- `IETF.RFC.8446.Alert.Description` (struct)
- `IETF.RFC.8446.Alert.Error` (enum)
- `IETF.RFC.8446.Alert.Level` (struct)
- `IETF.RFC.8446.CipherSuite` (struct)
- `IETF.RFC.8446.ContentType` (struct)
- `IETF.RFC.8446.Extension` (enum)
- `IETF.RFC.8446.Extension.CertificateAuthorities` (struct)
- `IETF.RFC.8446.Extension.CertificateAuthorities.Error` (enum)
- `IETF.RFC.8446.Extension.Cookie` (struct)
- `IETF.RFC.8446.Extension.Cookie.Error` (enum)
- `IETF.RFC.8446.Extension.Data` (struct)
- `IETF.RFC.8446.Extension.Data.Error` (enum)
- `IETF.RFC.8446.Extension.EarlyData` (enum)
- `IETF.RFC.8446.Extension.EarlyData.Error` (enum)
- `IETF.RFC.8446.Extension.EarlyData.Indication` (struct)
- `IETF.RFC.8446.Extension.EarlyData.Ticket` (struct)
- `IETF.RFC.8446.Extension.KeyShare` (enum)
- `IETF.RFC.8446.Extension.KeyShare.ClientHello` (struct)
- `IETF.RFC.8446.Extension.KeyShare.Entry` (struct)
- `IETF.RFC.8446.Extension.KeyShare.Error` (enum)
- `IETF.RFC.8446.Extension.KeyShare.HelloRetryRequest` (struct)
- `IETF.RFC.8446.Extension.KeyShare.ServerHello` (struct)
- `IETF.RFC.8446.Extension.NamedGroup` (struct)
- `IETF.RFC.8446.Extension.OidFilters` (struct)
- `IETF.RFC.8446.Extension.OidFilters.Error` (enum)
- `IETF.RFC.8446.Extension.OidFilters.Filter` (struct)
- `IETF.RFC.8446.Extension.Padding` (struct)
- `IETF.RFC.8446.Extension.Padding.Error` (enum)
- `IETF.RFC.8446.Extension.PostHandshakeAuth` (struct)
- `IETF.RFC.8446.Extension.PostHandshakeAuth.Error` (enum)
- `IETF.RFC.8446.Extension.PreSharedKey` (enum)
- `IETF.RFC.8446.Extension.PreSharedKey.Error` (enum)
- `IETF.RFC.8446.Extension.PreSharedKey.Identity` (struct)
- `IETF.RFC.8446.Extension.PreSharedKey.OfferedPsks` (struct)
- `IETF.RFC.8446.Extension.PreSharedKey.ServerHello` (struct)
- `IETF.RFC.8446.Extension.PskKeyExchangeMode` (struct)
- `IETF.RFC.8446.Extension.PskKeyExchangeModes` (struct)
- `IETF.RFC.8446.Extension.PskKeyExchangeModes.Error` (enum)
- `IETF.RFC.8446.Extension.SignatureAlgorithms` (struct)
- `IETF.RFC.8446.Extension.SignatureAlgorithms.Error` (enum)
- `IETF.RFC.8446.Extension.SignatureAlgorithmsCert` (struct)
- `IETF.RFC.8446.Extension.SignatureAlgorithmsCert.Error` (enum)
- `IETF.RFC.8446.Extension.SignatureScheme` (struct)
- `IETF.RFC.8446.Extension.SupportedGroups` (struct)
- `IETF.RFC.8446.Extension.SupportedGroups.Error` (enum)
- `IETF.RFC.8446.Extension.SupportedVersions` (enum)
- `IETF.RFC.8446.Extension.SupportedVersions.ClientHello` (struct)
- `IETF.RFC.8446.Extension.SupportedVersions.Error` (enum)
- `IETF.RFC.8446.Extension.SupportedVersions.ServerHello` (struct)
- `IETF.RFC.8446.ExtensionType` (struct)
- `IETF.RFC.8446.Handshake` (enum)
- `IETF.RFC.8446.Handshake.Certificate` (struct)
- `IETF.RFC.8446.Handshake.Certificate.Entry` (struct)
- `IETF.RFC.8446.Handshake.Certificate.Error` (enum)
- `IETF.RFC.8446.Handshake.CertificateRequest` (struct)
- `IETF.RFC.8446.Handshake.CertificateRequest.Error` (enum)
- `IETF.RFC.8446.Handshake.CertificateVerify` (struct)
- `IETF.RFC.8446.Handshake.CertificateVerify.Context` (enum)
- `IETF.RFC.8446.Handshake.CertificateVerify.Error` (enum)
- `IETF.RFC.8446.Handshake.ClientHello` (struct)
- `IETF.RFC.8446.Handshake.ClientHello.Error` (enum)
- `IETF.RFC.8446.Handshake.EncryptedExtensions` (struct)
- `IETF.RFC.8446.Handshake.EncryptedExtensions.Error` (enum)
- `IETF.RFC.8446.Handshake.EndOfEarlyData` (struct)
- `IETF.RFC.8446.Handshake.EndOfEarlyData.Error` (enum)
- `IETF.RFC.8446.Handshake.Finished` (struct)
- `IETF.RFC.8446.Handshake.Finished.Error` (enum)
- `IETF.RFC.8446.Handshake.KeyUpdate` (struct)
- `IETF.RFC.8446.Handshake.KeyUpdate.Error` (enum)
- `IETF.RFC.8446.Handshake.KeyUpdate.Request` (struct)
- `IETF.RFC.8446.Handshake.Message` (struct)
- `IETF.RFC.8446.Handshake.Message.Error` (enum)
- `IETF.RFC.8446.Handshake.MessageType` (struct)
- `IETF.RFC.8446.Handshake.NewSessionTicket` (struct)
- `IETF.RFC.8446.Handshake.NewSessionTicket.Error` (enum)
- `IETF.RFC.8446.Handshake.Reader` (struct)
- `IETF.RFC.8446.Handshake.ServerHello` (struct)
- `IETF.RFC.8446.Handshake.ServerHello.Downgrade` (enum)
- `IETF.RFC.8446.Handshake.ServerHello.Error` (enum)
- `IETF.RFC.8446.KeySchedule` (enum)
- `IETF.RFC.8446.KeySchedule.Binder` (enum)
- `IETF.RFC.8446.KeySchedule.HkdfLabel` (struct)
- `IETF.RFC.8446.KeySchedule.HkdfLabel.Error` (enum)
- `IETF.RFC.8446.KeySchedule.Label` (enum)
- `IETF.RFC.8446.KeySchedule.Transcript` (struct)
- `IETF.RFC.8446.KeySchedule.Witness` (struct)
- `IETF.RFC.8446.ProtocolVersion` (struct)
- `IETF.RFC.8446.Record` (struct)
- `IETF.RFC.8446.Record.Error` (enum)
- `IETF.RFC.8446.Record.InnerPlaintext` (struct)
- `IETF.RFC.8446.Record.InnerPlaintext.Error` (enum)
- `IETF.RFC.8446.Record.Limits` (enum)
- `IETF.RFC.8446.Record.Protection` (enum)
- `IETF.RFC.8446.Record.Protection.Error` (enum)
- `IETF.RFC.8446.Wire` (enum)
- `IETF.RFC.8446.Wire.Error` (enum)
- `IETF.RFC.8446.Wire.Reader` (struct)
