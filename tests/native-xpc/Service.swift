import Foundation
final class Bridge {
    let process = Process()
    let input = Pipe()
    let output = Pipe()
    init(_ config: Configuration) throws {
        process.executableURL = URL(fileURLWithPath: config.bridgeExecutable)
        process.arguments = ["--exact", "siwc::sessions::storage::keychain::owned::tests::broker_tests::transport_tests::native_xpc_bridge::native_xpc_bridge_worker", "--nocapture", "--test-threads=1"]
        process.environment = ["AI_POC_NATIVE_XPC_BRIDGE": "synthetic-v1", "TMPDIR": config.root]
        process.standardInput = input
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        try process.run()
        try String(process.processIdentifier).write(to: URL(fileURLWithPath: config.root).appendingPathComponent("bridge-\(process.processIdentifier).pid"), atomically: true, encoding: .utf8)
        var ready = false
        for _ in 0..<10 {
            guard let line = readLine() else { break }
            if line.contains("B20_READY") { ready = true; break }
        }
        if !ready { stop(); throw NSError(domain: "FixtureBridge", code: 1) }
    }
    func readLine() -> String? {
        var data = Data()
        while data.count < 16384 {
            guard let byte = try? output.fileHandleForReading.read(upToCount: 1), !byte.isEmpty else { return nil }
            data.append(byte)
            if byte.first == 10 { return String(data: data, encoding: .utf8) }
        }
        return nil
    }
    func call(_ frame: [String: Any]) -> Data {
        var encoded = json(frame); encoded.append(10)
        do { try input.fileHandleForWriting.write(contentsOf: encoded) }
        catch { return json(["outcome": "BridgeUnavailable"]) }
        for _ in 0..<10 {
            guard let line = readLine() else { break }
            if let range = line.range(of: "B20_REPLY "), let bytes = line[range.upperBound...].data(using: .utf8) { return bytes }
        }
        return json(["outcome": "BridgeUnavailable"])
    }
    func stop() {
        try? input.fileHandleForWriting.close()
        let deadline = Date().addingTimeInterval(2)
        while process.isRunning && Date() < deadline { Thread.sleep(forTimeInterval: 0.02) }
        if process.isRunning { process.terminate() }
    }
    deinit { stop() }
}
final class Session: NSObject, FixtureProtocol {
    let config: Configuration
    let lock = NSLock()
    var bridge: Bridge?
    var closed = false
    init(_ config: Configuration) { self.config = config }
    func probe(withReply reply: @escaping (Data) -> Void) { reply(json(["outcome": "ProbeReady"])) } // No grant or mock credential effect.
    func send(_ message: Data, withReply reply: @escaping (Data) -> Void) {
        lock.lock(); defer { lock.unlock() }
        guard !closed else { reply(json(["outcome": "Closed"])); return }
        guard message.count <= 1024 else { reply(json(["outcome": "Malformed", "native_limit": true])); return }
        // Lazy issuance: no Rust grant is created until a requirement-checked RPC arrives.
        do { if bridge == nil { bridge = try Bridge(config) } }
        catch { reply(json(["outcome": "BridgeUnavailable"])); return }
        reply(bridge!.call(["action": "send", "message": message.base64EncodedString()]))
    }
    func finish() -> Data {
        lock.lock(); defer { lock.unlock() }
        if closed { return json(["outcome": "Closed"]) }
        closed = true
        let result = bridge?.call(["action": "interrupt"]) ?? json(["outcome": "Closed", "no_grant_issued": true])
        let path = URL(fileURLWithPath: config.root).appendingPathComponent("cleanup-\(UUID().uuidString).json")
        try? result.write(to: path, options: [.atomic])
        bridge?.stop(); bridge = nil
        return result
    }
    func close(withReply reply: @escaping (Data) -> Void) { reply(finish()) }
}
final class Delegate: NSObject, NSXPCListenerDelegate {
    let config: Configuration
    init(_ config: Configuration) { self.config = config }
    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        guard #available(macOS 13, *) else { return false }
        guard connection.effectiveUserIdentifier == getuid() else { return false }
        // serviceListener does NOT support listener-level requirements (SDK contract).
        // Set the accepted connection's requirement before resume; invalid RPCs cannot issue grants.
        connection.setCodeSigningRequirement(requirement(config.clientID))
        let session = Session(config)
        connection.exportedInterface = NSXPCInterface(with: FixtureProtocol.self)
        connection.exportedObject = session
        connection.invalidationHandler = { _ = session.finish() }
        connection.interruptionHandler = { _ = session.finish() }
        connection.resume()
        return true
    }
}
@main struct ServiceMain {
    static func main() {
        do {
            let config = try Configuration.load()
            try String(getpid()).write(to: URL(fileURLWithPath: config.root).appendingPathComponent("service.pid"), atomically: true, encoding: .utf8)
            let listener = NSXPCListener.service()
            let delegate = Delegate(config)
            listener.delegate = delegate
            // Hard fixture lifetime; no persistent service installation or live broker state.
            DispatchQueue.global().asyncAfter(deadline: .now() + 15) { exit(0) }
            withExtendedLifetime(delegate) { listener.resume() }
        } catch { exit(2) }
    }
}
