import Foundation
import Darwin
final class GateBox {
    let lock=NSLock();var data: Data?
    func set(_ d:Data) { lock.lock();defer{lock.unlock()};if data == nil { data=d } }
    func get()->Data? { lock.lock();defer{lock.unlock()};return data }
}
func gateCall(_ connection:NSXPCConnection, _ frame:Data?, _ operation:String)->[String:Any] {
    let box=GateBox()
    guard let proxy=connection.remoteObjectProxyWithErrorHandler({ e in let x=e as NSError;box.set(gateJSON(["state":"xpc_error","code":x.code,"domain":x.domain])) }) as? FixtureProtocol else { return ["state":"proxy_unavailable"] }
    if operation == "probe" { proxy.probe { box.set($0) } }
    else if operation == "close" { proxy.close { box.set($0) } }
    else { proxy.send(frame ?? Data()) { box.set($0) } }
    let deadline=Date().addingTimeInterval(8)
    while box.get() == nil && Date() < deadline { RunLoop.current.run(until:Date().addingTimeInterval(0.01)) }
    guard let d=box.get(),d.count <= 16384,let result=try? JSONSerialization.jsonObject(with:d) as? [String:Any] else { return ["state":"timeout_or_invalid_reply"] }
    return result
}
@main struct ClientMain {
    static func main() {
        alarm(12)
        do {
            let app=try gateImage().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            #if HOST_LAUNCHER
            guard CommandLine.arguments.count == 2 else { exit(2) }
            let peer=app.appendingPathComponent("Contents/MacOS/Peer").path
            let values: [String] = [peer,CommandLine.arguments[1]]
            let strings: [UnsafeMutablePointer<CChar>?] = values.map { value in value.withCString { strdup($0) } }
            defer { strings.forEach { free($0) } }
            var args=strings+[nil]
            execv(peer, &args);exit(2)
            #else
            let c=try GateConfig.load(app)
            let scenario=CommandLine.arguments.last ?? ""
            guard ["control","valid","wrong-server","malformed","unsupported","oversized","bad-peer","duplicate","interrupted","closed","wrong-run","boolean-version"].contains(scenario) else { exit(2) }
            if scenario == "control" { print(String(data:gateJSON(["state":"control","peer_policy_guards":try gatePeerGuards(c),"probes":gateProbes(c)]),encoding:.utf8)!);return }
            let service=app.appendingPathComponent("Contents/XPCServices/SyntheticWorker.xpc")
            let expected=try gateRequirement(service,c.serviceID)
            let connection=NSXPCConnection(serviceName:c.serviceID);connection.remoteObjectInterface=NSXPCInterface(with:FixtureProtocol.self)
            connection.setCodeSigningRequirement(scenario == "wrong-server" ? "identifier \"\(c.serviceID).wrong\"" : expected)
            connection.resume()
            let probe=gateCall(connection,nil,"probe")
            var result=probe
            if probe["state"] as? String == "ready" {
                if scenario == "interrupted" { connection.invalidate() }
                if scenario == "closed" { _=gateCall(connection,nil,"close") }
                var frame=gateJSON(["version":1,"operation":scenario == "unsupported" ? "unapproved" : "native_probes","run":c.run])
                if scenario == "wrong-run" { frame=gateJSON(["version":1,"operation":"native_probes","run":UUID().uuidString]) }
                if scenario == "boolean-version" { frame=gateJSON(["version":true,"operation":"native_probes","run":c.run]) }
                if scenario == "malformed" { frame=Data("{".utf8) }
                if scenario == "oversized" { frame=Data(repeating:65,count:1025) }
                result=gateCall(connection,frame,"send");result["probe"]=probe
                if scenario == "duplicate" { result["duplicate"]=gateCall(connection,frame,"send") }
                result["close"]=gateCall(connection,nil,"close")
            }
            connection.invalidate()
            #if BAD_PEER
            result["different_binary_same_identifier"]=true
            #endif
            print(String(data:gateJSON(result),encoding:.utf8)!)
            #endif
        } catch { print("{\"state\":\"signature_or_configuration_failed\"}");exit(2) }
    }
}

// Offline native parser/requirement regressions; no candidate becomes connection authority.
func gatePeerGuards(_ c: GateConfig) throws -> [String: Bool] {
    let original=try JSONSerialization.jsonObject(with:JSONEncoder().encode(c)) as! [String:Any]
    let cases: [(String,Any)] = [("missing",[:]),("one_arch",["x86_64":String(repeating:"a",count:40)]),("empty",["x86_64":"","arm64":""]),("invalid_hex",["x86_64":String(repeating:"z",count:40),"arm64":String(repeating:"a",count:40)]),("extra_arch",["x86_64":String(repeating:"a",count:40),"arm64":String(repeating:"b",count:40),"other":String(repeating:"c",count:40)])]
    var results: [String:Bool]=[:]
    for (name, hashes) in cases {
        var candidate=original;candidate["peerHashes"]=hashes
        do {
            let value=try JSONDecoder().decode(GateConfig.self,from:JSONSerialization.data(withJSONObject:candidate))
            _=try gatePeerRequirement(value);results[name]=false
        } catch { results[name]=true }
    }
    guard results.values.allSatisfy({$0}) else { throw GateError.signature }
    return results
}
