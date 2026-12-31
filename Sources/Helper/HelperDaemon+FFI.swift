import Foundation

@_silgen_name("ac_resolve_gateway")
func ac_resolve_gateway(_ lease: OpaquePointer, _ host: UnsafePointer<CChar>, _ servers: UnsafePointer<CChar>, _ interface: UnsafePointer<CChar>) -> UnsafeMutablePointer<CChar>?

final class GatewayLookupLease: @unchecked Sendable {
    let handle: OpaquePointer
    init?() { guard let handle = ac_gateway_claim() else { return nil }; self.handle = handle }
    deinit { ac_gateway_free(handle) }
}
@_silgen_name("ac_gateway_claim") func ac_gateway_claim() -> OpaquePointer?
@_silgen_name("ac_gateway_active") func ac_gateway_active(_ lease: OpaquePointer) -> Bool
@_silgen_name("ac_gateway_free") func ac_gateway_free(_ lease: OpaquePointer)

@_silgen_name("ac_login_direct_interface") func ac_login_direct_interface() -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_managed_proxy_set_binary") private func ac_managed_proxy_set_binary_c32(_ path: UnsafePointer<CChar>, _ verifier: (@convention(c) (UnsafePointer<CChar>?) -> Bool)?, _ testMode: UInt32)
/// Bool and 8/16-bit values cross to Rust as 32-bit integers (DESIGN.md §79.5).
func ac_managed_proxy_set_binary(_ path: UnsafePointer<CChar>, _ verifier: (@convention(c) (UnsafePointer<CChar>?) -> Bool)?, _ testMode: Bool) { ac_managed_proxy_set_binary_c32(path, verifier, testMode ? 1 : 0) }
@_silgen_name("ac_managed_proxy_stop_all") func ac_managed_proxy_stop_all()
@_silgen_name("ac_managed_proxy_clean_legacy") func ac_managed_proxy_clean_legacy()
@_silgen_name("ac_managed_proxy_probe") func ac_managed_proxy_probe(_ server: UnsafePointer<CChar>, _ rules: UnsafePointer<CChar>) -> UnsafeMutablePointer<CChar>?

@_silgen_name("ac_network_check_without_engine")
func ac_network_check_without_engine() -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_proxy_only_network_check_run")
func ac_proxy_only_network_check_run(_ job: OpaquePointer) -> UnsafeMutablePointer<CChar>?

@_silgen_name("ac_proxy_only_connections_run")
func ac_proxy_only_connections_run(_ job: OpaquePointer) -> UnsafeMutablePointer<CChar>?

@_silgen_name("ac_reroute_enable")
func ac_reroute_enable(_ uid: UInt32)
@_silgen_name("ac_reroute_status")
func ac_reroute_status() -> UnsafeMutablePointer<CChar>?
@_silgen_name("ac_reroute_drop_protection_changed")
func ac_reroute_drop_protection_changed()

@_silgen_name("ac_handover_new")
func ac_handover_new(_ dropProtection: UInt32, _ egressActive: UInt32) -> OpaquePointer?
@_silgen_name("ac_handover_free")
func ac_handover_free(_ handle: OpaquePointer)
@_silgen_name("ac_handover_step")
func ac_handover_step(_ handle: OpaquePointer, _ eventJSON: UnsafePointer<CChar>) -> UnsafeMutablePointer<CChar>?
