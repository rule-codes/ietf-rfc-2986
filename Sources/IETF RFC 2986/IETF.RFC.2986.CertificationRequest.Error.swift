public import ISO_8824_1

extension IETF.RFC.`2986`.CertificationRequest {
    @frozen public enum Error<Signing: Swift.Error>: Swift.Error {
        case encoding(ISO.`8824`.`1`.Error)
        case signing(Signing)
    }
}

extension IETF.RFC.`2986`.CertificationRequest.Error: Swift.Equatable where Signing: Swift.Equatable {}
extension IETF.RFC.`2986`.CertificationRequest.Error: Swift.Hashable where Signing: Swift.Hashable {}
