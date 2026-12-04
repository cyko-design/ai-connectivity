// Disposable fixture protocol only. No Keychain, credentials, network or application integration.
import Foundation
@objc(Batch20FixtureProtocol) protocol FixtureProtocol {
    func probe(withReply reply: @escaping (Data) -> Void)
    func send(_ message: Data, withReply reply: @escaping (Data) -> Void)
    func close(withReply reply: @escaping (Data) -> Void)
}
struct Configuration: Decodable {
    let serviceID: String
    let clientID: String
    let bridgeExecutable: String
    let root: String
    static func load() throws -> Configuration {
        let url = Bundle.main.resourceURL!.appendingPathComponent("config.json")
        return try JSONDecoder().decode(Configuration.self, from: Data(contentsOf: url))
    }
}
func json(_ value: [String: Any]) -> Data { (try? JSONSerialization.data(withJSONObject: value, options: [.sortedKeys])) ?? Data() }
func requirement(_ id: String) -> String { "identifier \"\(id)\"" } // Runner-generated identifiers only.
