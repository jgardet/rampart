# Hybrid post-quantum TLS at the edge

Rampart intentionally serves plain HTTP and must be deployed behind a TLS-terminating reverse proxy.
That proxy is the first practical place to deploy post-quantum protection because captured TLS traffic
can be stored now and decrypted later if classical key agreement becomes weak.

Use TLS 1.3 with a standardized hybrid group. For ordinary internet deployments the preferred group is
`X25519MLKEM768` (RFC 10024). Hybrid key agreement preserves security if either the classical X25519 or
ML-KEM half remains sound. Keep classical fallback available during the transition and measure what is
actually negotiated.

## Requirements

- TLS 1.3 enabled; do not enable obsolete protocol versions.
- A proxy and TLS library with RFC 10024 hybrid-group support.
- Real-client testing, including paths through corporate middleboxes. Some broken endpoints fail when
  a ClientHello spans multiple TCP segments; see <https://tldr.fail/>.
- Monitoring/logging of the negotiated group when the proxy exposes it. Count actual hybrid sessions;
  merely installing a capable library is not evidence of migration.

## Caddy example

Recent Caddy releases use Go's TLS stack. Go 1.24+ supports hybrid X25519+ML-KEM key agreement and
normally enables it by default when TLS 1.3 is available. Verify the exact behavior of the deployed
version rather than assuming it.

```caddyfile
idp.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

Check the negotiated group with a TLS client that can name hybrid groups, for example a current OpenSSL
3.5+ build. Offering hybrid first plus a classical fallback shows what the server actually prefers:

```sh
openssl s_client -connect idp.example.com:443 -servername idp.example.com \
  -tls1_3 -groups X25519MLKEM768:X25519 </dev/null
```

Inspect the output for TLS 1.3 and `Negotiated TLS1.3 group: X25519MLKEM768`. Exact output wording
differs by OpenSSL version; if classical X25519 is negotiated instead, the server or middlebox path is
not using hybrid key agreement. A stricter negative test is to offer only `-groups X25519MLKEM768`:
that handshake should succeed when hybrid support is required and fail when it is absent.

## nginx/OpenSSL note

nginx can use RFC 10024 groups when built against a TLS library that implements them. Distribution
packages often use older OpenSSL builds without hybrid support. If nginx is required, use a current
OpenSSL-based build and configure the group list explicitly, for example:

```nginx
ssl_protocols TLSv1.3;
# Exact group names/configuration depend on the nginx and OpenSSL versions.
# Confirm support with, for example: openssl list -tls-groups | grep -i mlkem
```

Do not copy version-specific group configuration blindly. Validate with a real client and capture the
negotiated group from proxy telemetry.

## Rollout checklist

1. Inventory every public Rampart endpoint and every upstream identity-provider connection.
2. Upgrade the edge proxy/TLS library in staging.
3. Test current browsers, command-line clients, service clients, and corporate-network paths.
4. Enable hybrid groups while retaining classical fallback.
5. Measure negotiated groups and middlebox failure rates.
6. Document fallback/rollback steps and the owner of the TLS configuration.
7. Re-test after proxy or TLS-library upgrades; support can regress or change defaults.

Rampart itself does not need to terminate TLS to benefit. The application should continue to trust only
the proxy boundary documented in the deployment guide, and administrators should not expose the plain
HTTP listener directly to untrusted networks.
