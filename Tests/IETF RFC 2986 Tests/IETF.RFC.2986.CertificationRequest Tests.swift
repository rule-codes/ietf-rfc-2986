import IETF_RFC_2986
import IETF_RFC_5280
import IETF_RFC_8017
import ISO_8824_1
import ISO_8825_1
import NIST_FIPS_186
import Testing

private typealias Request = IETF.RFC.`2986`.CertificationRequest
private typealias Info = IETF.RFC.`2986`.CertificationRequestInfo

private func bytes(of request: Request) throws -> [UInt8] {
    var serializer = ISO.`8825`.`1`.DER.Serializer()
    try serializer.serialize(request)
    return serializer.serializedBytes
}

private struct Refusal: Swift.Error, Equatable {}

@Suite
struct `IETF.RFC.2986.CertificationRequest Tests` {
    @Test(arguments: [Fixture.ecdsa, Fixture.rsa, Fixture.plain])
    func `A request of openssl is written back to the same bytes`(der: [UInt8]) throws {
        let request = try Request(derEncoded: der)
        #expect(try bytes(of: request) == der)

        let rebuilt = try Request(
            certificationRequestInfo: request.certificationRequestInfo,
            signatureAlgorithm: request.signatureAlgorithm,
            signature: request.signature
        )
        #expect(rebuilt == request)
        #expect(try bytes(of: rebuilt) == der)
    }

    @Test(arguments: [Fixture.ecdsa, Fixture.rsa, Fixture.plain])
    func `A request of openssl is signed by its own key`(der: [UInt8]) throws {
        let request = try Request(derEncoded: der)
        #expect(request.isSigned(verifying: verify))
    }

    @Test(arguments: [Fixture.ecdsa, Fixture.rsa])
    func `The extensionRequest attribute is read as extensions`(der: [UInt8]) throws {
        let info = try Request(derEncoded: der).certificationRequestInfo
        let extensions = try #require(try info.extensionRequest)
        #expect(
            extensions.map(\.extnID) == [
                IETF.RFC.`5280`.BasicConstraints.extensionID,
                IETF.RFC.`5280`.KeyUsage.extensionID,
                IETF.RFC.`5280`.SubjectAlternativeName.extensionID,
            ]
        )
        #expect(extensions.map(\.critical) == [true, true, false])
        #expect(try IETF.RFC.`5280`.SubjectAlternativeName(extensions[2]).names == [.dNSName("example.com"), .dNSName("www.example.com")])
        #expect(try IETF.RFC.`5280`.Attribute(extensionRequest: extensions) == info.attributes.first)
    }

    @Test
    func `A request without attributes keeps the empty field`() throws {
        let info = try Request(derEncoded: Fixture.plain).certificationRequestInfo
        #expect(info.attributes.isEmpty)
        #expect(try info.extensionRequest == nil)
    }

    @Test
    func `Signing with the RSA key of openssl gives the bytes of openssl`() throws {
        let key = try IETF.RFC.`8017`.PrivateKey(derEncoded: ISO.`8825`.`1`.DER.parse(Fixture.rsaPrivateKey))
        let original = try Request(derEncoded: Fixture.rsa)
        let request = try Request(
            certificationRequestInfo: original.certificationRequestInfo,
            signatureAlgorithm: original.signatureAlgorithm,
            signing: { message throws(ISO.`8824`.`1`.Error) in
                try ISO.`8824`.`1`.BitString(bytes: ArraySlice(IETF.RFC.`8017`.RSASSA.PKCS1(.sha256).sign(message, key: key) ?? []))
            }
        )
        #expect(try bytes(of: request) == Fixture.rsa)
    }

    @Test
    func `A request made and signed with P-256 checks after it is read`() throws {
        let key = try NIST.FIPS.`186`.ECDSA.P256.PrivateKey(rawRepresentation: Array(1...32))
        let other = try Request(derEncoded: Fixture.ecdsa).certificationRequestInfo
        let name = IETF.RFC.`5280`.SubjectAlternativeName([.dNSName("example.org")])
        let info = Info(
            subject: other.subject,
            subjectPKInfo: IETF.RFC.`5280`.SubjectPublicKeyInfo(
                algorithm: other.subjectPKInfo.algorithm,
                subjectPublicKey: try ISO.`8824`.`1`.BitString(bytes: ArraySlice(key.publicKey.uncompressed))
            ),
            attributes: [try IETF.RFC.`5280`.Attribute(extensionRequest: [try name.makeExtension()])]
        )
        let made = try Request(certificationRequestInfo: info, signatureAlgorithm: ecdsaWithSHA256) { message throws(ISO.`8824`.`1`.Error) in
            try encoded(key.signature(for: message))
        }
        let read = try Request(derEncoded: bytes(of: made))
        #expect(read == made)
        #expect(read.isSigned(verifying: verify))
        #expect(try read.certificationRequestInfo.extensionRequest == [try name.makeExtension()])
    }

    @Test
    func `A changed request is not signed by its key`() throws {
        var der = Fixture.ecdsa
        let index = try #require(der.firstIndex(of: UInt8(ascii: "E")))
        der[index] = UInt8(ascii: "F")
        #expect(try !Request(derEncoded: der).isSigned(verifying: verify))
    }

    @Test
    func `A signer that fails gives its own error`() throws {
        let info = try Request(derEncoded: Fixture.plain).certificationRequestInfo
        let error = #expect(throws: Request.Error<Refusal>.self) {
            _ = try Request(certificationRequestInfo: info, signatureAlgorithm: ecdsaWithSHA256) { _ throws(Refusal) in throw Refusal() }
        }
        guard case .signing(Refusal()) = error else {
            Issue.record("expected the signer's error, got \(String(describing: error))")
            return
        }
    }

    @Test
    func `An attribute without a value is neither signed nor read`() throws {
        var info = try Request(derEncoded: Fixture.plain).certificationRequestInfo
        info.attributes = [IETF.RFC.`5280`.Attribute(type: [1, 2, 3], values: [])]
        let error = #expect(throws: Request.Error<Refusal>.self) {
            _ = try Request(certificationRequestInfo: info, signatureAlgorithm: ecdsaWithSHA256) { _ throws(Refusal) in throw Refusal() }
        }
        guard case .encoding = error else {
            Issue.record("expected an encoding error, got \(String(describing: error))")
            return
        }
        #expect(throws: ISO.`8824`.`1`.Error.self) {
            try Info(derEncoded: Self.info(tail: [0xa0, 0x08, 0x30, 0x06, 0x06, 0x02, 0x2a, 0x03, 0x31, 0x00]))
        }
    }

    @Test
    func `An info with a value in its attribute is read`() throws {
        let info = try Info(derEncoded: Self.info(tail: Self.attribute))
        #expect(info.attributes.map(\.type) == [[1, 2, 3]])
    }

    @Test
    func `Every truncated request is refused`() {
        for count in 0..<Fixture.ecdsa.count {
            #expect(throws: ISO.`8824`.`1`.Error.self) {
                try Request(derEncoded: Array(Fixture.ecdsa.prefix(count)))
            }
        }
    }

    @Test
    func `An empty request is refused`() {
        #expect(throws: ISO.`8824`.`1`.Error.self) {
            try Request(derEncoded: [0x30, 0x00])
        }
    }

    @Test
    func `Bytes after the request are refused`() {
        #expect(throws: ISO.`8824`.`1`.Error.self) {
            try Request(derEncoded: Fixture.ecdsa + [0x05, 0x00])
        }
    }

    @Test
    func `A version other than v1 is refused`() {
        #expect(throws: ISO.`8824`.`1`.Error.self) {
            try Info(derEncoded: Self.info(version: 1, tail: Self.attribute))
        }
    }

    @Test
    func `An info without the attributes field is refused`() {
        #expect(throws: ISO.`8824`.`1`.Error.self) {
            try Info(derEncoded: Self.info(tail: []))
        }
    }

    @Test
    func `Attributes under another tag are refused`() {
        #expect(throws: ISO.`8824`.`1`.Error.self) {
            try Info(derEncoded: Self.info(tail: [0xa1] + Self.attribute.dropFirst()))
        }
    }

    @Test
    func `Attributes out of the order of DER are refused`() {
        let low: [UInt8] = [0x30, 0x08, 0x06, 0x02, 0x2a, 0x03, 0x31, 0x02, 0x05, 0x00]
        let high: [UInt8] = [0x30, 0x08, 0x06, 0x02, 0x2a, 0x04, 0x31, 0x02, 0x05, 0x00]
        #expect(throws: Never.self) {
            try Info(derEncoded: Self.info(tail: [0xa0, 0x14] + low + high))
        }
        #expect(throws: ISO.`8824`.`1`.Error.self) {
            try Info(derEncoded: Self.info(tail: [0xa0, 0x14] + high + low))
        }
    }

    @Test
    func `An empty extension request is refused`() {
        #expect(throws: ISO.`8824`.`1`.Error.self) {
            try IETF.RFC.`5280`.Attribute(extensionRequest: [])
        }
    }

    @Test
    func `An extension request that is not one attribute with one value is refused`() throws {
        var info = try Request(derEncoded: Fixture.ecdsa).certificationRequestInfo
        let attribute = try #require(info.attributes.first)
        let value = try #require(attribute.values.first)

        info.attributes = [attribute, attribute]
        #expect(throws: ISO.`8824`.`1`.Error.self) { try info.extensionRequest }

        info.attributes = [IETF.RFC.`5280`.Attribute(type: attribute.type, values: [value, value])]
        #expect(throws: ISO.`8824`.`1`.Error.self) { try info.extensionRequest }

        info.attributes = [IETF.RFC.`5280`.Attribute(type: attribute.type, values: [])]
        #expect(throws: ISO.`8824`.`1`.Error.self) { try info.extensionRequest }

        info.attributes = [IETF.RFC.`5280`.Attribute(type: attribute.type, values: [try ISO.`8825`.`1`.`Any`(erasing: ISO.`8824`.`1`.Null())])]
        #expect(throws: ISO.`8824`.`1`.Error.self) { try info.extensionRequest }
    }

    private static let attribute: [UInt8] = [0xa0, 0x0a, 0x30, 0x08, 0x06, 0x02, 0x2a, 0x03, 0x31, 0x02, 0x05, 0x00]

    private static func info(version: UInt8 = 0, tail: [UInt8]) -> [UInt8] {
        let content: [UInt8] = [0x02, 0x01, version, 0x30, 0x00, 0x30, 0x0a, 0x30, 0x04, 0x06, 0x02, 0x2a, 0x03, 0x03, 0x02, 0x00, 0x01] + tail
        return [0x30, UInt8(content.count)] + content
    }
}
