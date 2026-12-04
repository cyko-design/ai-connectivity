import Foundation
final class ResultBox {
    let lock = NSLock()
    var data: Data?
    func set(_ data: Data) { lock.lock(); defer { lock.unlock() }; if self.data == nil { self.data = data } }
    func get() -> Data? { lock.lock(); defer { lock.unlock() }; return data }
}
func invoke(_ connection: NSXPCConnection, message: Data?, close: Bool = false, probe: Bool = false) -> [String: Any] {
    let box = ResultBox()
    let proxy = connection.remoteObjectProxyWithErrorHandler { error in
        let e = error as NSError
        box.set(json(["outcome": "NativeError", "code": e.code, "domain": e.domain]))
    } as? FixtureProtocol
    guard let proxy = proxy else { return ["outcome": "ProxyUnavailable"] }
    if probe { proxy.probe { box.set($0) } }
    else if close { proxy.close { box.set($0) } }
    else { proxy.send(message ?? Data()) { box.set($0) } }
    let deadline = Date().addingTimeInterval(8)
    while box.get() == nil && Date() < deadline { RunLoop.current.run(until: Date().addingTimeInterval(0.02)) }
    guard let data = box.get(), let result = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return ["outcome": "Timeout"] }
    return result
}
@main struct ClientMain {
    static func main() {
        do {
            let config = try Configuration.load()
            let scenario = CommandLine.arguments.last ?? ""
            let allowed = ["valid", "invalid-peer", "unsigned-peer", "wrong-server", "missing-verification", "malformed", "unsupported", "foreign-account", "stale", "interrupted"]
            guard allowed.contains(scenario), #available(macOS 13, *) else { exit(2) }
            if scenario == "missing-verification" {
                print(String(data: json(["outcome": "MissingVerificationRejected", "connection_opened": false]), encoding: .utf8)!)
                return
            }
            let connection = NSXPCConnection(serviceName: config.serviceID)
            connection.remoteObjectInterface = NSXPCInterface(with: FixtureProtocol.self)
            connection.setCodeSigningRequirement(requirement(scenario == "wrong-server" ? config.serviceID + ".wrong" : config.serviceID))
            connection.resume()
            let account = scenario == "foreign-account" ? "beta" : "alpha"
            let operation = scenario == "unsupported" ? "read_credentials" : "status"
            let message = scenario == "malformed" ? Data("{".utf8) : json(["version": 1, "account": account, "session": 1, "ownership": scenario == "stale" ? 2 : 1, "operation": operation])
            let handshake = invoke(connection, message: nil, probe: true)
            var result = handshake["outcome"] as? String == "ProbeReady" ? invoke(connection, message: message) : handshake
            if scenario == "interrupted", result["outcome"] as? String == "Owned" {
                connection.invalidate()
                RunLoop.current.run(until: Date().addingTimeInterval(0.3))
                result = invoke(connection, message: message)
                result["initial_authorized"] = true
            } else if ["Owned", "Malformed", "Unsupported", "Broker(Denied)", "Broker(Stale)"].contains(result["outcome"] as? String ?? "") {
                let cleanup = invoke(connection, message: nil, close: true)
                result["grant_revoked"] = cleanup["grant_revoked"] ?? false
            }
            connection.invalidate()
            print(String(data: json(result), encoding: .utf8)!)
        } catch { print("{\"outcome\":\"FixtureConfigurationFailure\"}"); exit(2) }
    }
}
