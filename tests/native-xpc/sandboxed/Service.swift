import Foundation
import Security
import Darwin
struct GateFrame: Decodable { let version: Int; let operation: String; let run: String }
final class GateSession: NSObject, FixtureProtocol {
    let config: GateConfig
    let workspace: URL
    let lock = NSLock()
    var used = false
    var closed = false
    init(_ c: GateConfig, _ w: URL) { config=c; workspace=w }
    func probe(withReply reply: @escaping (Data)->Void) { lock.lock();defer { lock.unlock() };guard !closed else { reply(gateJSON(["state":"closed"]));return };reply(gateJSON(["state":"ready","run":config.run,"pid":getpid(),"workspace":workspace.path,"authority":"os_connection_sealed_peer_cdhash"])) }
    func send(_ message: Data, withReply reply: @escaping (Data)->Void) {
        lock.lock(); defer { lock.unlock() }
        guard !closed, !used else { reply(gateJSON(["state":"closed"]));return }
        guard message.count <= 1024, let frame = try? JSONSerialization.jsonObject(with: message) as? [String:Any], Set(frame.keys) == Set(["version","operation","run"]), let typed = try? JSONDecoder().decode(GateFrame.self, from: message), typed.version == 1, typed.operation == "native_probes", typed.run == config.run else { reply(gateJSON(["state":"invalid_request"])); return }
        used=true
        do {
            let child = Bundle.main.bundleURL.appendingPathComponent("Contents/MacOS/Child")
            _ = try gateRequirement(child, config.childID)
            let childInfo = try gateInfo(child, config.childID)
            guard (childInfo[kSecCodeInfoEntitlementsDict as String] as? [String:Any] ?? [:]).isEmpty else { throw GateError.entitlement }
            let process = Process(); let out = Pipe()
            process.executableURL=child; process.arguments=["--gate-a-native-child"]; process.environment=["PATH":"/usr/bin:/bin"]
            process.standardInput=FileHandle.nullDevice;process.standardOutput=out;process.standardError=FileHandle.nullDevice
            try process.run()
            try gateJSON(["run":config.run,"pid":process.processIdentifier]).write(to:workspace.appendingPathComponent("child.json"), options:.atomic)
            var data=Data()
            while data.count < 4097 {
                let part=try out.fileHandleForReading.read(upToCount:4097-data.count) ?? Data()
                if part.isEmpty { break }; data.append(part)
            }
            if data.count > 4096 { process.terminate() }
            process.waitUntilExit()
            guard data.count <= 4096, process.terminationStatus == 0, let report=try JSONSerialization.jsonObject(with:data) as? [String:Any] else { throw GateError.request }
            let own=gateProbes(config)
            reply(gateJSON(["state":"completed","run":config.run,"service_probes":own,"service_denied":gateAllDenied(own),"child":report,"child_pid":process.processIdentifier]))
        } catch { reply(gateJSON(["state":"native_child_or_validation_failed"])) }
    }
    func close(withReply reply: @escaping (Data)->Void) { lock.lock(); closed=true; lock.unlock(); reply(gateJSON(["state":"closed"])); DispatchQueue.main.asyncAfter(deadline:.now()+0.1) { exit(0) } }
}
final class GateDelegate: NSObject, NSXPCListenerDelegate {
    let config: GateConfig
    let workspace: URL
    let peerRequirement: String
    init(_ c: GateConfig, _ w: URL, _ r: String) { config=c; workspace=w;peerRequirement=r }
    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection)->Bool {
        guard #available(macOS 13,*), connection.effectiveUserIdentifier == getuid() else { return false }
        connection.setCodeSigningRequirement(peerRequirement)
        let session=GateSession(config,workspace)
        connection.exportedInterface=NSXPCInterface(with:FixtureProtocol.self);connection.exportedObject=session
        connection.invalidationHandler={ exit(0) }; connection.interruptionHandler={ exit(0) }
        connection.resume();return true
    }
}
@main struct ServiceMain {
    static func main() {
        alarm(15)
        var stage="configuration"
        var workspace: URL?
        do {
            let c=try GateConfig.load(Bundle.main.bundleURL)
            stage="sandbox_and_workspace"
            let w=try gateSelfSandbox(c); workspace=w
            stage="sealed_peer_requirement"
            let requirement=try gatePeerRequirement(c)
            stage="listener"
            let listener=NSXPCListener.service();let delegate=GateDelegate(c,w,requirement);listener.delegate=delegate
            withExtendedLifetime(delegate) { listener.resume() }
        } catch {
            if let w=workspace {
                var diagnostic: [String:Any] = ["stage":stage,"error":String(describing:error)]
                try? gateJSON(diagnostic).write(to:w.appendingPathComponent("startup-failure.json"),options:.atomic)
            }
            exit(3)
        }
    }
}
