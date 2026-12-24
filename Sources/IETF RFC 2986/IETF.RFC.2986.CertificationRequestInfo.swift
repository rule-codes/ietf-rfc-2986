public import IETF_RFC_5280
public import ISO_8824_1
public import ISO_8825_1

extension IETF.RFC.`2986` {
    @frozen public struct CertificationRequestInfo: Hashable {
        public var subject: IETF.RFC.`5280`.Name

        public var subjectPKInfo: IETF.RFC.`5280`.SubjectPublicKeyInfo

        public var attributes: [IETF.RFC.`5280`.Attribute]

        public init(
            subject: IETF.RFC.`5280`.Name,
            subjectPKInfo: IETF.RFC.`5280`.SubjectPublicKeyInfo,
            attributes: [IETF.RFC.`5280`.Attribute] = []
        ) {
            self.subject = subject
            self.subjectPKInfo = subjectPKInfo
            self.attributes = attributes
        }
    }
}

extension IETF.RFC.`2986`.CertificationRequestInfo {
    public var extensionRequest: [IETF.RFC.`5280`.Extension]? {
        get throws(ISO.`8824`.`1`.Error) {
            let requests = self.attributes.filter { $0.type == IETF.RFC.`5280`.Attribute.extensionRequest }
            guard let request = requests.first else {
                return nil
            }
            guard requests.count == 1, let value = request.values.first, request.values.count == 1 else {
                throw ISO.`8824`.`1`.Error.invalidASN1Object(reason: "extensionRequest is one attribute with a SINGLE VALUE")
            }
            return try IETF.RFC.`2986`.ExtensionRequest(asn1Any: value).extensions
        }
    }
}

extension IETF.RFC.`2986`.CertificationRequestInfo: ISO.`8825`.`1`.DER.ImplicitlyTaggable {
    public static var defaultIdentifier: ISO.`8824`.`1`.Identifier {
        .sequence
    }

    public init(derEncoded node: ISO.`8825`.`1`.Node, withIdentifier identifier: ISO.`8824`.`1`.Identifier) throws(ISO.`8824`.`1`.Error) {
        self = try ISO.`8825`.`1`.DER.sequence(node, identifier: identifier) { (nodes: inout ISO.`8825`.`1`.Node.Collection.Iterator) throws(ISO.`8824`.`1`.Error) -> Self in
            let version = try Int(derEncoded: &nodes)
            guard version == Self.version else {
                throw ISO.`8824`.`1`.Error.invalidASN1Object(reason: "CertificationRequestInfo has version \(version); RFC 2986 defines only v1(0)")
            }
            let subject = try IETF.RFC.`5280`.Name(derEncoded: &nodes)
            let subjectPKInfo = try IETF.RFC.`5280`.SubjectPublicKeyInfo(derEncoded: &nodes)
            let attributes = try ISO.`8825`.`1`.DER.set(
                of: IETF.RFC.`5280`.Attribute.self,
                identifier: Self.attributesIdentifier,
                nodes: &nodes
            )
            try Self.checkValues(of: attributes)
            return Self(subject: subject, subjectPKInfo: subjectPKInfo, attributes: attributes)
        }
    }

    public func serialize(into coder: inout ISO.`8825`.`1`.DER.Serializer, withIdentifier identifier: ISO.`8824`.`1`.Identifier) throws(ISO.`8824`.`1`.Error) {
        try Self.checkValues(of: self.attributes)
        try coder.appendConstructedNode(identifier: identifier) { (coder: inout ISO.`8825`.`1`.DER.Serializer) throws(ISO.`8824`.`1`.Error) in
            try coder.serialize(Self.version)
            try coder.serialize(self.subject)
            try coder.serialize(self.subjectPKInfo)
            try coder.serializeSetOf(self.attributes, identifier: Self.attributesIdentifier)
        }
    }
}

extension IETF.RFC.`2986`.CertificationRequestInfo {
    private static var version: Int { 0 }

    private static var attributesIdentifier: ISO.`8824`.`1`.Identifier {
        ISO.`8824`.`1`.Identifier(tagWithNumber: 0, tagClass: .contextSpecific)
    }

    private static func checkValues(of attributes: [IETF.RFC.`5280`.Attribute]) throws(ISO.`8824`.`1`.Error) {
        for attribute in attributes where attribute.values.isEmpty {
            throw ISO.`8824`.`1`.Error.invalidASN1Object(reason: "Attribute \(attribute.type) has no value; its values are SET SIZE (1..MAX)")
        }
    }
}
