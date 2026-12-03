import Foundation
import CXShareCore

public final class XShareEngineBridge {
    private var handle: OpaquePointer?

    public init?(configJSON: String) {
        self.handle = configJSON.withCString { cStr in
            xshare_engine_create(cStr)
        }
        if self.handle == nil { return nil }
    }

    deinit {
        if let h = handle {
            xshare_engine_destroy(h)
        }
    }

    public func start() -> (quicPort: UInt16, tcpPort: UInt16)? {
        guard let h = handle else { return nil }
        var qp: UInt16 = 0
        var tp: UInt16 = 0
        let rc = xshare_engine_start(h, nil, nil, &qp, &tp)
        return rc == 0 ? (qp, tp) : nil
    }

    public func listPeersJSON() -> String {
        guard let h = handle, let ptr = xshare_engine_list_peers_json(h) else {
            return "[]"
        }
        defer { xshare_string_free(ptr) }
        return String(cString: ptr)
    }

    public func respondToOffer(transferIdHex: String, accept: Bool) -> Bool {
        guard let h = handle else { return false }
        return transferIdHex.withCString { cTid in
            xshare_engine_respond_offer(h, cTid, accept ? 1 : 0) == 0
        }
    }
}
