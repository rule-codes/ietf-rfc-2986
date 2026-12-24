import IETF_RFC_2986
import IETF_RFC_5280
import IETF_RFC_8017
import ISO_8824_1
import ISO_8825_1
import NIST_FIPS_186

let ecdsaWithSHA256 = IETF.RFC.`5280`.AlgorithmIdentifier(algorithm: [1, 2, 840, 10045, 4, 3, 2])

func verify(_ request: IETF.RFC.`2986`.CertificationRequest, _ key: IETF.RFC.`5280`.SubjectPublicKeyInfo) -> Bool {
    let message = request.certificationRequestInfoBytes
    let keyBytes = Array(key.subjectPublicKey.bytes)
    do {
        switch request.signatureAlgorithm.algorithm {
        case ecdsaWithSHA256.algorithm:
            let publicKey = try NIST.FIPS.`186`.ECDSA.P256.PublicKey(uncompressed: keyBytes)
            let node = try ISO.`8825`.`1`.DER.parse(request.signature.bytes)
            let signature = try ISO.`8825`.`1`.DER.sequence(node, identifier: .sequence) { (nodes: inout ISO.`8825`.`1`.Node.Collection.Iterator) throws(ISO.`8824`.`1`.Error) in
                (r: padded(try ArraySlice<UInt8>(derEncoded: &nodes)), s: padded(try ArraySlice<UInt8>(derEncoded: &nodes)))
            }
            return publicKey.isValidSignature(try NIST.FIPS.`186`.ECDSA.P256.Signature(r: signature.r, s: signature.s), for: message)

        case IETF.RFC.`8017`.Identifier.sha256WithRSAEncryption:
            let publicKey = try IETF.RFC.`8017`.Key(derEncoded: ISO.`8825`.`1`.DER.parse(keyBytes))
            return IETF.RFC.`8017`.RSASSA.PKCS1(.sha256).verify(Array(request.signature.bytes), for: message, key: publicKey)

        default:
            return false
        }
    } catch {
        return false
    }
}

func encoded(_ signature: NIST.FIPS.`186`.ECDSA.P256.Signature) throws(ISO.`8824`.`1`.Error) -> ISO.`8824`.`1`.BitString {
    var serializer = ISO.`8825`.`1`.DER.Serializer()
    try serializer.appendConstructedNode(identifier: .sequence) { (coder: inout ISO.`8825`.`1`.DER.Serializer) throws(ISO.`8824`.`1`.Error) in
        try coder.serialize(minimal(signature.r))
        try coder.serialize(minimal(signature.s))
    }
    return try ISO.`8824`.`1`.BitString(bytes: ArraySlice(serializer.serializedBytes))
}

private func padded(_ integer: ArraySlice<UInt8>) -> [UInt8] {
    let magnitude = integer.drop { $0 == 0 }
    return Array(repeating: 0, count: max(0, 32 - magnitude.count)) + magnitude
}

private func minimal(_ magnitude: [UInt8]) -> ArraySlice<UInt8> {
    let trimmed = magnitude.drop { $0 == 0 }
    return trimmed.first.map { $0 & 0x80 != 0 } ?? true ? [0] + trimmed : trimmed
}
