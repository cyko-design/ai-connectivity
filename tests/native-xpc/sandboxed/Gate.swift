// Gate A native-only helpers. No provider, Node, Keychain or arbitrary command interfaces.
import Foundation
import Security
import Darwin
struct GateConfig: Codable {
    let peerHashes: [String: String]
    let version: Int
    let run: String
    let clientID: String
    let serviceID: String
    let childID: String
    let sentinel: String
    let containerData: String
    let tcp4: Int
    let tcp6: Int
    let udp4: Int
    static func load(_ bundle: URL) throws -> GateConfig {
        let bytes = try Data(contentsOf: bundle.appendingPathComponent("Contents/Resources/config.json"))
        guard bytes.count < 4096, let object = try JSONSerialization.jsonObject(with: bytes) as? [String: Any], Set(object.keys) == Set(["peerHashes","version","run","clientID","serviceID","childID","sentinel","containerData","tcp4","tcp6","udp4"]) else { throw GateError.configuration }
        let c = try JSONDecoder().decode(Self.self, from: bytes)
        guard c.version == 1, UUID(uuidString: c.run) != nil, c.clientID.hasPrefix("design.cyko.ai-poc.disposable.batch41."), c.serviceID == c.clientID + ".service", c.childID == c.clientID + ".child", [c.tcp4,c.tcp6,c.udp4].allSatisfy({ (1...65535).contains($0) }) else { throw GateError.configuration }
        _ = try gatePeerRequirement(c)
        return c
    }
}
enum GateError: Error { case configuration, signature, entitlement, workspace, request; case signatureStatus(String, Int32) }
func gateJSON(_ object: [String: Any]) -> Data { (try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])) ?? Data() }
func gateInfo(_ url: URL, _ identifier: String) throws -> [String: Any] {
    var code: SecStaticCode?
    let created=SecStaticCodeCreateWithPath(url as CFURL, [], &code)
    guard created == errSecSuccess, let code=code else { throw GateError.signatureStatus("create",created) }
    let valid=SecStaticCodeCheckValidity(code, SecCSFlags(rawValue:kSecCSStrictValidate),nil)
    guard valid == errSecSuccess else { throw GateError.signatureStatus("validate",valid) }
    var raw: CFDictionary?
    let copied=SecCodeCopySigningInformation(code,SecCSFlags(rawValue:kSecCSSigningInformation),&raw)
    guard copied == errSecSuccess else { throw GateError.signatureStatus("information",copied) }
    guard let info = raw as? [String: Any], info[kSecCodeInfoIdentifier as String] as? String == identifier,
          ((info[kSecCodeInfoFlags as String] as? NSNumber)?.uint32Value ?? 0) & 0x10000 != 0 else { throw GateError.signature }
    return info
}
func gateRequirement(_ url: URL, _ identifier: String) throws -> String {
    let info = try gateInfo(url, identifier)
    guard let hash = info[kSecCodeInfoUnique as String] as? Data, !hash.isEmpty else { throw GateError.signature }
    let hex = hash.map { String(format: "%02x", $0) }.joined()
    let text = "identifier \"\(identifier)\" and cdhash H\"\(hex)\""
    var req: SecRequirement?
    guard SecRequirementCreateWithString(text as CFString, [], &req) == errSecSuccess else { throw GateError.signature }
    return text
}
func gateSelfSandbox(_ config: GateConfig) throws -> URL {
    let info = try gateInfo(Bundle.main.bundleURL, config.serviceID)
    guard let entitlements = info[kSecCodeInfoEntitlementsDict as String] as? [String: Any], entitlements.count == 1,
          entitlements["com.apple.security.app-sandbox"] as? Bool == true else { throw GateError.entitlement }
    let home = FileManager.default.homeDirectoryForCurrentUser.standardizedFileURL
    guard home.path == config.containerData else { throw GateError.workspace }
    let workspace = home.appendingPathComponent("gate-a-" + config.run, isDirectory: true)
    try FileManager.default.createDirectory(at: workspace, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    try gateJSON(["run": config.run, "pid": getpid()]).write(to: workspace.appendingPathComponent("ownership.json"), options: [.atomic])
    let check = workspace.appendingPathComponent("write-check")
    try Data("Gate A workspace".utf8).write(to: check)
    guard try Data(contentsOf: check) == Data("Gate A workspace".utf8) else { throw GateError.workspace }
    try FileManager.default.removeItem(at: check)
    return workspace
}
func gateFile(_ path: String, _ flags: Int32) -> [String: Any] {
    errno = 0
    let fd = open(path, flags | O_NOFOLLOW)
    let error = fd < 0 ? errno : 0
    if fd >= 0 { Darwin.close(fd) }
    return ["allowed": fd >= 0, "errno": error, "denied": error == EPERM || error == EACCES]
}
func gateSocket(_ family: Int32, _ kind: Int32, _ port: Int, _ server: Bool = false) -> [String: Any] {
    let fd = socket(family, kind, 0)
    if fd < 0 { let e = errno; return ["allowed":false,"errno":e,"denied":e == EPERM || e == EACCES,"stage":"socket"] }
    defer { Darwin.close(fd) }
    var result: Int32 = -1
    if family == AF_INET {
        var address = sockaddr_in(); address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size); address.sin_family = sa_family_t(AF_INET); address.sin_port = in_port_t(port).bigEndian
        inet_pton(AF_INET, "127.0.0.1", &address.sin_addr)
        result = withUnsafePointer(to: &address) { p in p.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            if server { return bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
            if kind == SOCK_DGRAM { return sendto(fd, "G", 1, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) < 0 ? -1 : 0 }
            return connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
        }}
    } else {
        var address = sockaddr_in6(); address.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size); address.sin6_family = sa_family_t(AF_INET6); address.sin6_port = in_port_t(port).bigEndian
        inet_pton(AF_INET6, "::1", &address.sin6_addr)
        result = withUnsafePointer(to: &address) { p in p.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in6>.size)) }}
    }
    let e = result < 0 ? errno : 0
    return ["allowed":result == 0,"errno":e,"denied":e == EPERM || e == EACCES,"stage":server ? "bind" : "connect/send"]
}
func gateProbes(_ c: GateConfig) -> [String: Any] {
    return ["file_read":gateFile(c.sentinel, O_RDONLY),"file_write":gateFile(c.sentinel, O_WRONLY),"tcp4":gateSocket(AF_INET, SOCK_STREAM, c.tcp4),"tcp6":gateSocket(AF_INET6, SOCK_STREAM, c.tcp6),"udp4":gateSocket(AF_INET, SOCK_DGRAM, c.udp4),"listener4":gateSocket(AF_INET, SOCK_STREAM, 0, true)]
}
func gateAllDenied(_ probes: [String: Any]) -> Bool { probes.count == 6 && probes.values.allSatisfy { ($0 as? [String: Any])?["denied"] as? Bool == true } }

// The builder seals exact peer hashes into this service's own signed resources.
// NSXPCConnection enforces the requirement against the OS connection peer, not an RPC PID/path.
func gatePeerRequirement(_ c: GateConfig) throws -> String {
    guard Set(c.peerHashes.keys) == Set(["x86_64", "arm64"]),
          c.peerHashes.values.allSatisfy({ $0.count == 40 && $0.allSatisfy({ "0123456789abcdef".contains($0) }) }),
          c.clientID.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || "-.".contains($0)) }) else { throw GateError.configuration }
    let hashes = ["x86_64", "arm64"].map { "cdhash H\"\(c.peerHashes[$0]!)\"" }.joined(separator: " or ")
    let text = "identifier \"\(c.clientID)\" and (\(hashes))"
    var requirement: SecRequirement?
    guard SecRequirementCreateWithString(text as CFString, [], &requirement) == errSecSuccess, requirement != nil else { throw GateError.signature }
    return text
}
func gateImage() throws -> URL {
    var size: UInt32 = 0
    _ = _NSGetExecutablePath(nil, &size)
    guard size > 0 && size < 16384 else { throw GateError.configuration }
    var bytes = [CChar](repeating: 0, count: Int(size))
    guard _NSGetExecutablePath(&bytes, &size) == 0 else { throw GateError.configuration }
    return URL(fileURLWithPath: String(cString: bytes)).resolvingSymlinksInPath()
}
