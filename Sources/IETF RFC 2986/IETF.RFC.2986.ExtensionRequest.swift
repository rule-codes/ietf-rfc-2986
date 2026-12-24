internal import IETF_RFC_5280
internal import ISO_8824_1
internal import ISO_8825_1

extension IETF.RFC.`2986` {
    struct ExtensionRequest {
        let extensions: [IETF.RFC.`5280`.Extension]

        init(_ extensions: [IETF.RFC.`5280`.Extension]) throws(ISO.`8824`.`1`.Error) {
            guard !extensions.isEmpty else {
                throw ISO.`8824`.`1`.Error.invalidASN1Object(reason: "Extensions is SEQUENCE SIZE (1..MAX) OF Extension; got an empty sequence")
            }
            self.extensions = extensions
        }
    }
}

extension IETF.RFC.`2986`.ExtensionRequest: ISO.`8825`.`1`.DER.ImplicitlyTaggable {
    static var defaultIdentifier: ISO.`8824`.`1`.Identifier {
        .sequence
    }

    init(derEncoded node: ISO.`8825`.`1`.Node, withIdentifier identifier: ISO.`8824`.`1`.Identifier) throws(ISO.`8824`.`1`.Error) {
        try self.init(ISO.`8825`.`1`.DER.sequence(of: IETF.RFC.`5280`.Extension.self, identifier: identifier, rootNode: node))
    }

    func serialize(into coder: inout ISO.`8825`.`1`.DER.Serializer, withIdentifier identifier: ISO.`8824`.`1`.Identifier) throws(ISO.`8824`.`1`.Error) {
        try coder.serializeSequenceOf(self.extensions, identifier: identifier)
    }
}
