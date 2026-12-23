public import IETF_RFC_5280
public import ISO_8824
public import ISO_8825

extension IETF.RFC.`2986` {
    @frozen public struct CertificationRequest: Hashable {
        public let certificationRequestInfo: IETF.RFC.`2986`.CertificationRequestInfo

        public let signatureAlgorithm: IETF.RFC.`5280`.AlgorithmIdentifier

        public let signature: ISO.`8824`.BitString

        public let certificationRequestInfoBytes: [UInt8]
    }
}

extension IETF.RFC.`2986`.CertificationRequest {
    public init(
        certificationRequestInfo: IETF.RFC.`2986`.CertificationRequestInfo,
        signatureAlgorithm: IETF.RFC.`5280`.AlgorithmIdentifier,
        signature: ISO.`8824`.BitString
    ) throws(ISO.`8824`.Error) {
        var serializer = ISO.`8825`.DER.Serializer()
        try serializer.serialize(certificationRequestInfo)
        self.init(
            certificationRequestInfo: certificationRequestInfo,
            signatureAlgorithm: signatureAlgorithm,
            signature: signature,
            certificationRequestInfoBytes: serializer.serializedBytes
        )
    }

    public init<Signing: Swift.Error>(
        certificationRequestInfo: IETF.RFC.`2986`.CertificationRequestInfo,
        signatureAlgorithm: IETF.RFC.`5280`.AlgorithmIdentifier,
        signing sign: ([UInt8]) throws(Signing) -> ISO.`8824`.BitString
    ) throws(Error<Signing>) {
        var serializer = ISO.`8825`.DER.Serializer()
        do throws(ISO.`8824`.Error) {
            try serializer.serialize(certificationRequestInfo)
        } catch {
            throw .encoding(error)
        }
        let bytes = serializer.serializedBytes
        let signature: ISO.`8824`.BitString
        do throws(Signing) {
            signature = try sign(bytes)
        } catch {
            throw .signing(error)
        }
        self.init(
            certificationRequestInfo: certificationRequestInfo,
            signatureAlgorithm: signatureAlgorithm,
            signature: signature,
            certificationRequestInfoBytes: bytes
        )
    }

    public func isSigned(
        verifying signature: (IETF.RFC.`2986`.CertificationRequest, IETF.RFC.`5280`.SubjectPublicKeyInfo) -> Bool
    ) -> Bool {
        signature(self, self.certificationRequestInfo.subjectPKInfo)
    }
}

extension IETF.RFC.`2986`.CertificationRequest: ISO.`8825`.DER.ImplicitlyTaggable {
    public static var defaultIdentifier: ISO.`8824`.Identifier {
        .sequence
    }

    public init(derEncoded node: ISO.`8825`.Node, withIdentifier identifier: ISO.`8824`.Identifier) throws(ISO.`8824`.Error) {
        self = try ISO.`8825`.DER.sequence(node, identifier: identifier) { (nodes: inout ISO.`8825`.Node.Collection.Iterator) throws(ISO.`8824`.Error) -> Self in
            guard let info = nodes.next() else {
                throw ISO.`8824`.Error.invalidASN1Object(reason: "CertificationRequest is missing certificationRequestInfo")
            }
            return Self(
                certificationRequestInfo: try IETF.RFC.`2986`.CertificationRequestInfo(derEncoded: info),
                signatureAlgorithm: try IETF.RFC.`5280`.AlgorithmIdentifier(derEncoded: &nodes),
                signature: try ISO.`8824`.BitString(derEncoded: &nodes),
                certificationRequestInfoBytes: Array(info.encodedBytes)
            )
        }
    }

    public func serialize(into coder: inout ISO.`8825`.DER.Serializer, withIdentifier identifier: ISO.`8824`.Identifier) throws(ISO.`8824`.Error) {
        try coder.appendConstructedNode(identifier: identifier) { (coder: inout ISO.`8825`.DER.Serializer) throws(ISO.`8824`.Error) in
            coder.serializeRawBytes(self.certificationRequestInfoBytes)
            try coder.serialize(self.signatureAlgorithm)
            try coder.serialize(self.signature)
        }
    }
}
