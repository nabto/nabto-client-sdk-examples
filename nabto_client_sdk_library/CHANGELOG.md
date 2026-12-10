# Changelog

## [5.16.1] - 2026-12-10

### Changed
 * Same code as 5.16.0. 5.16.0 was tagged from master without a release branch
   and with an incomplete changelog. 5.16.1 is made from the `5.16` branch.

## [5.16.0] - 2026-12-09

### Added
 * New error codes `NABTO_CLIENT_EC_CERTIFICATE_VERIFICATION_FAILED`, returned
   if the TLS certificate of the basestation could not be verified, and
   `NABTO_CLIENT_EC_RESPONSE_TOO_LARGE`, returned if a CoAP response payload is
   larger than 1 MiB.
 * `--sct` option to the `simple_coap_client` example.
 * Experimental: Nabto Edge datagrams and UDP tunnels. The
   `nabto_client_udp_tunnel_*` functions in `nabto_client_experimental.h`
   open a tunnel to a UDP service of a device with the matching experimental
   embedded SDK and give the application a local UDP port. The feature, its
   protocol and its API can change or be removed in a later release without
   notice.

### Changed
 * DTLS, keys, fingerprints and password authentication now use OpenSSL
   instead of mbedTLS, also on iOS. The `MBEDTLS_DEBUG_LEVEL` environment
   variable no longer has an effect.
 * nabto-common-cpp is updated and is now built as a vcpkg overlay port
   (`build-scripts/vcpkg/ports/nabto-common-cpp`) from the `common`
   submodule and used through `find_package(NabtoCommonCpp)`. mbedTLS is no
   longer a dependency.
 * The minimum supported Apple OS versions are now macOS 11.0 and iOS 15.0
   (previously macOS 10.15 and iOS 13.0). The Apple builds now use Xcode 26,
   which only supports deployment targets from macOS 11 and iOS 15.
 * The client now refuses streams opened by the device, since it never
   listens for them, instead of queueing them until the connection closes.
 * Only AES128 CCM and GCM cipher suites are offered in DTLS.
 * CoAP responses are limited to 1 MiB.
 * The connection option `KeepAliveRetryInterval` must be greater than 0, and
   connection options are validated before they are applied.
 * The library is now built as C++20 and the vendored 3rd party libraries are
   removed in favour of vcpkg.
 * The log callback is thread safe and can be removed after the client is
   stopped.

### Fixed
 * Crash on a null default channel after an unexpected first DTLS packet.
 * Connection teardown, keep alive and `CLOSED` events: `CLOSED` is sent once,
   the keep alive callback is no longer called twice, pending connection event
   waits are resolved when the connection stops and the DTLS connection is kept
   alive in the hello timer handler.
 * Listeners (mDNS resolver, connection events) are initialized and released on
   the io thread. TCP tunnels are stopped and released on the io thread in
   `nabto_client_tcp_tunnel_free`, and a TCP tunnel open or accept is not
   completed after stop.
 * The relay device-attached callback is invoked only once.
 * The P2P socket receive loop stops on persistent errors.
 * Future timed waits, waking waiters with callbacks and lock reset.
 * CoAP payloads are kept valid and requests are stopped when freed.
 * Packets shorter than the header are dropped.
 * An mDNS cache is not created after the context is stopped.
 * Apple: an off-by-one in the mDNS TXT record parser, the mDNS browser and
   services are stopped on their own thread, an mDNS query retain cycle is
   broken, HTTP header handling and partial transfers are fixed and stopping
   cancels HTTP requests.
 * Leak of Java byte arrays in the SWIG typemaps.
 * Several lifetime, thread safety and exception safety fixes in the C++
   wrapper.

### Security
 * Secrets are redacted from API logs and NULL string arguments are rejected.
 * Password authentication secrets handling is hardened.
 * The relay load balancer response and the rendezvous handling of device input
   and probes are hardened, and the nesting of all parsed CBOR is bounded.

## [5.15.5] - 2026-10-21

### Security
 * HTTPS server certificates are now verified on Linux. Requests fail if the certificate does not chain to a trusted Mozilla root or does not match the hostname.

### Added
 * `nabto_client.dll` now has a Windows version resource.

### Changed
 * Upgraded dependencies.

## [5.15.4] - 2026-06-26

### Fixed
 * Fixed an HTTP issue on Apple platforms.

## [5.15.3] - 2026-06-22

### Changed
 * The iOS xcframework has been rebuilt and renamed from `NabtoEdgeClientApiFW.xcframework` to `NabtoEdgeClientApi.xcframework`.
 * Bumped the minimum supported Apple platform versions.

## [5.15.1] - 2026-05-07

### Fixed
 * The build system now create proper release artifacts
 * Mac shutdown issue

## [5.15.0] - 2026-05-06

### Fixed
 * Upgraded dependencies

### Added
 * New connection option to ignore if a device is currently not attached and instead wait to connect to the device until it attaches.

### Changed
 * CI build system

## [5.13.0] - 2023-11-21

### Fixed
 * A problem with large coap block requests and responses has been fixed.
 * TCP Tunnelling resources could be leaked.

## [5.12.1] - 2023-08-03

### Added
 * A general connect timeout for connections has been added, the default connect
   timeout is now 2 minutes, unless other things terminates a connect attempt
   before the 2 minutes has passed.

## [5.12.0] - 2022-12-16

### Added
 * An error code telling if a tcp tunnel is created on a privileged port while
   the user does not have access to use that port.

### Fixed
 * nabto_client_tcp_tunnel_get_local_port returned Ok even if a tunnel was not
   created.

### Changed
 * In some special cases streaming could use a large amount of memory, this has
   been changed such that the memory usage is limited related to the flight
   size.

## [5.11.0] - 2022-09-12
### Changed
 * fixed a bug in Android where enabling wifi was not handled properly.
 * Update mbedtls and boost 3party modules

## [5.10.0] - 2022-08-25
### Changed
 * When connecting to a device, if a DTLS clientHello packet is received in response to a clientHello, the Nabto Client will switch to function as a DTLS server towards the device.
 * Server keys are now ignored by basestations on SCT connects, so the Nabto Client now allows connections without a server key if an SCT is set.
 * The Nabto Client now gets its stun server configuration from the basestation.

### Added
 * new experimental function for set a certificate directly instead of deriving it from the private key.

## [5.9.0] - 2022-05-31

### Changed
 * On macOS and iOS, a system mDNS implementation is now used instead of a custom implementation. All APIs and semantics are the same - but it is now simpler to pass Apple's reviews.

### Bugfixes
 * Fixed a bug in client relay endpoint shuffle.

## [5.8.0] - 2021-11-15

### Bugfixes
 * There was a buffer read overrun in the stun client.

### Added
 * nabto_client_stop2 and nabto_client_future_set_callback2 which provides an
   error code if the underlying operation would give an error

### Changed
 * The documentation for stop behavior has been updated. Some undocumented
   behavior has been documented and in the process the code has been updated to
   match the documentation.
 * nabto_client_stream_abort has changed name to nabto_client_stream_stop and
   the former has been deprecated.
 * NABTO_CLIENT_EC_ABORTED has been made an alias for NABTO_CLIENT_EC_STOPPED
   and they now has the same value. NABTO_CLIENT_EC_ABORTED has been deprecated.
 * Versioning of master and feature branches has changed.

## [5.7.0] - 2021-09-21

### Added
 * Connection option to control timeout of first DTLS response from device (milliseconds): `DtlsHelloTimeout`. Note that the default value is 10 seconds which then replaces the earlier fixed timeout of 120 seconds.

### Changed
 * Only relevant symbols are exported allowing Nabto 5/Edge client to coexist with Nabto 4/Micro clients.
 * Several minor bug fixes and leaks


## [5.4.1] - 2021-06-02

### Changed
  * Add armv7s support on iOS and change build to use native cmake iOS support.

## [5.4.0] - 2021-02-23

### Changed
  * Mdns uses multiple interfaces when querying for local devices. Previously only the OS configured default interface was used.

## [5.2.0] - 2020-11-23

### Added

  * Password authentication using PAKE.
  * MDNS subtype resolving
  * MDNS txt records resolving.
  * Stable MDNS scan interface.
  * Stop functions for several types to help RAII usage patterns.


### Changed

  * Direct ip connections can now be made without having a device and product id.

### Breaking Changes

#### MDNS subtype connections

Before 5.2 the default mdns connection behavior was to scan for all
devices and search the the device in the list of all the
devices. After 5.2 including 5.2 the default behavior is to use the
mdns subtype of the device when creating a local connection.  To use
local connections with devices which is older than 5.2 the option
ScanLocalConnect needs to be set.

#### Local UDP Ping when using direct candidates.

After 5.2 including 5.2 the clients is doing a local udp ping before a
direct candidate connection is made. Devices which is older than 5.2
does not support local ping and hence does not work with direct
candidates.

## [5.1.0] - 2020-06-30

## Added

 - Server Connect Tokens.
 - Tunnel support is moved from experimental to stable.

## [5.0.0] - 2019-12-01

Initial release.
