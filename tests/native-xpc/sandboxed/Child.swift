import Foundation
import Darwin
@main struct ChildMain {
    static func main() {
        alarm(5)
        guard CommandLine.arguments.count == 2, CommandLine.arguments[1] == "--gate-a-native-child" else { exit(2) }
        do {
            let bundle = try gateImage().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            let config = try GateConfig.load(bundle)
            // Foundation home resolution is not sandbox authority for an unentitled child.
            // Verify positive access to the exact service-owned workspace instead.
            let check=URL(fileURLWithPath:config.containerData).appendingPathComponent("gate-a-"+config.run).appendingPathComponent("native-child-write-check")
            let content=Data("Gate A inherited workspace".utf8)
            try content.write(to:check,options:.withoutOverwriting)
            guard try Data(contentsOf:check)==content else { throw GateError.workspace }
            try FileManager.default.removeItem(at:check)
            let results = gateProbes(config)
            let homeMatches = FileManager.default.homeDirectoryForCurrentUser.path == config.containerData
            print(String(data: gateJSON(["workspace_read_write":true,"native_child":true,"pid":getpid(),"home_matches":homeMatches,"probes":results,"denied":gateAllDenied(results)]), encoding:.utf8)!)
        } catch { print("{\"error\":\"child_configuration\"}"); exit(2) }
    }
}
