public import IETF_RFC_5280
public import ISO_8824_1
internal import ISO_8825_1

extension IETF.RFC.`5280`.Attribute {
    public static var extensionRequest: ISO.`8824`.`1`.ObjectIdentifier {
        [1, 2, 840, 113_549, 1, 9, 14]
    }

    public init(extensionRequest extensions: [IETF.RFC.`5280`.Extension]) throws(ISO.`8824`.`1`.Error) {
        let request = try IETF.RFC.`2986`.ExtensionRequest(extensions)
        self.init(type: Self.extensionRequest, values: [try ISO.`8825`.`1`.`Any`(erasing: request)])
    }
}
