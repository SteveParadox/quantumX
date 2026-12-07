"""TLS is the sole cryptographic protocol. No application key schedule or record cipher."""

from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any, Protocol, Self

from cryptography.hazmat.primitives.asymmetric import mldsa
from OpenSSL import SSL, crypto

from .errors import AuthenticationError, ConfigurationError
from .files import credential_file
from .identity import AuthenticationProvider, KeyStore, PeerIdentity, PinnedPeer
from .policy import DEFAULT_POLICY, AuthenticationMode, CryptoPolicy, NegotiatedSecurity
from .revocation import RevocationAuthority

ALPN = b"quantumx/3"
HYBRID_GROUP = "X25519MLKEM768"
CIPHER = "TLS_AES_256_GCM_SHA384"


class Role(StrEnum):
    CLIENT = "client"
    SERVER = "server"


@dataclass(frozen=True)
class Capabilities:
    backend: str
    required_group: str = HYBRID_GROUP
    protocol: str = "TLSv1.3"
    cipher: str = CIPHER
    authentication: str = "classical X.509 with mandatory out-of-band SPKI authorization"
    # There is deliberately no unconditional "PQ available" advertisement.
    availability: str = "negotiated group must be verified on every connection"


class CryptographicProvider(Protocol):
    role: Role
    capabilities: Capabilities
    revocations: RevocationAuthority

    def new_connection(self) -> SSL.Connection: ...
    def verify(self, connection: SSL.Connection) -> PeerIdentity: ...
    def check_active(self) -> None: ...
    @property
    def credential_expiration(self) -> float: ...
    def subscribe_credentials(self, callback): ...
    def security(self, connection: SSL.Connection) -> NegotiatedSecurity: ...


class TLSProvider:
    """Maintained pyOpenSSL/OpenSSL provider with fail-closed post-negotiation policy.

    The binding does not expose a group-list setter. OpenSSL chooses from its
    implemented defaults; a classical negotiation is rejected before confirmation
    or application I/O. Never reach into private CFFI pointers to configure groups.
    """

    def __init__(
        self,
        *,
        role: Role,
        keys: KeyStore,
        trust_roots: Path,
        peer: PinnedPeer,
        crl_bundle: Path | None = None,
        policy: CryptoPolicy = DEFAULT_POLICY,
        revocations: RevocationAuthority | None = None,
    ):
        if not isinstance(role, Role) or not isinstance(peer, PinnedPeer):
            raise ConfigurationError("An explicit role and pinned peer policy are required")
        self.role = role
        if not isinstance(policy, CryptoPolicy):
            raise ConfigurationError("A validated cryptographic policy is required")
        self._policy = policy
        if not isinstance(revocations, RevocationAuthority) or revocations.durable is not True:
            raise ConfigurationError("An explicit persistent peer revocation authority is required")
        self.revocations = revocations
        self._keys = keys
        self._peer: AuthenticationProvider = peer
        backend = SSL.SSLeay_version(SSL.SSLEAY_VERSION).decode("ascii")
        # OpenSSL >=3.5 introduced the standardized hybrid group. Alternatives,
        # external OQS providers and unrecognized backends are not supported here.
        import re

        version = re.match(r"OpenSSL (\d+)\.(\d+)\.(\d+)", backend)
        if version is None or tuple(map(int, version.groups())) < (3, 5, 0):
            raise ConfigurationError("This provider requires OpenSSL 3.5 or newer")
        self.capabilities = Capabilities(backend, authentication=policy.authentication.value)
        try:
            method = SSL.TLS_CLIENT_METHOD if role is Role.CLIENT else SSL.TLS_SERVER_METHOD
            ctx = SSL.Context(method)
            ctx.set_min_proto_version(SSL.TLS1_3_VERSION)
            ctx.set_max_proto_version(SSL.TLS1_3_VERSION)
            ctx.set_tls13_ciphersuites(CIPHER.encode("ascii"))
            ctx.set_options(SSL.OP_NO_COMPRESSION | SSL.OP_NO_RENEGOTIATION | SSL.OP_NO_TICKET)
            ctx.set_session_cache_mode(SSL.SESS_CACHE_OFF)
            # Default verifier, with no callback capable of overriding chain failures.
            ctx.set_verify(SSL.VERIFY_PEER | SSL.VERIFY_FAIL_IF_NO_PEER_CERT)
            ctx.set_verify_depth(4)
            with credential_file(trust_roots, limit=1048576) as (_, descriptor):
                ctx.load_verify_locations(descriptor)
            store = ctx.get_cert_store()
            if store is None:
                raise ConfigurationError("Certificate store is unavailable")
            flags = crypto.X509StoreFlags.X509_STRICT
            if crl_bundle is not None:
                with credential_file(crl_bundle, limit=1048576) as (_, descriptor):
                    store.load_locations(descriptor)
                flags |= crypto.X509StoreFlags.CRL_CHECK | crypto.X509StoreFlags.CRL_CHECK_ALL
            store.set_flags(flags)
            keys.configure(ctx)
            if role is Role.CLIENT:
                ctx.set_alpn_protos([ALPN])
            else:

                def select_alpn(_connection, offered):
                    if ALPN not in offered:
                        raise AuthenticationError("Required ALPN is absent")
                    return ALPN

                ctx.set_alpn_select_callback(select_alpn)
            local = SSL.Connection(ctx, None).get_certificate(as_cryptography=True)
            if local is None:
                raise ConfigurationError("A local identity certificate is required")
            try:
                policy.validate_key(local.public_key())
            except AuthenticationError:
                raise ConfigurationError(
                    "Local key does not satisfy authentication policy"
                ) from None
            # Managed custody may have been invalidated since configuration.
            # Check again immediately before publishing the provider context.
            check = getattr(keys, "check_active", None)
            if check is not None:
                check()
            self.local_certificate = local
            self._context = ctx
        except (SSL.Error, crypto.Error, OSError):
            raise ConfigurationError("Cannot configure the TLS provider") from None

    @classmethod
    async def create_async(cls, *, budget: float = 10, **configuration: Any) -> Self:
        from .workers import Workload, run_blocking

        return await run_blocking(
            lambda: cls(**configuration), budget=budget, workload=Workload.HANDSHAKE
        )

    def new_connection(self) -> SSL.Connection:
        self.check_active()
        conn = SSL.Connection(self._context, None)
        if self.role is Role.CLIENT:
            conn.set_connect_state()
            conn.set_tlsext_host_name(self._peer.name.encode("ascii"))
        else:
            conn.set_accept_state()
        return conn

    @property
    def policy(self):
        return self._policy

    def verify(self, connection: SSL.Connection) -> PeerIdentity:
        """Only call after do_handshake succeeds (some backends crash if queried early)."""
        if not connection.get_finished() or not connection.get_peer_finished():
            raise AuthenticationError("TLS key confirmation is absent")
        if (
            connection.get_protocol_version_name() != "TLSv1.3"
            or connection.get_group_name() != HYBRID_GROUP
            or connection.get_cipher_name() != CIPHER
            or connection.get_alpn_proto_negotiated() != ALPN
        ):
            raise AuthenticationError("TLS negotiation does not meet the required hybrid policy")
        cert = connection.get_peer_certificate(as_cryptography=True)
        if cert is None or not connection.get_peer_finished():
            raise AuthenticationError("Peer authentication or TLS key confirmation is absent")
        if self.policy.authentication is AuthenticationMode.POST_QUANTUM:
            chain = connection.get_verified_chain(as_cryptography=True)
            if not chain or any(
                not isinstance(item.public_key(), mldsa.MLDSA65PublicKey)
                or item.signature_algorithm_oid.dotted_string != "2.16.840.1.101.3.4.3.18"
                for item in chain
            ):
                raise AuthenticationError(
                    "PQ authentication requires an ML-DSA-65 certificate chain"
                )
        identity = self._peer.verify(cert, server_peer=self.role is Role.CLIENT, policy=self.policy)
        self.revocations.check(identity.spki_sha256)
        self.check_active()
        return identity

    def check_active(self):
        now = datetime.now(UTC)
        if (
            not self.local_certificate.not_valid_before_utc
            <= now
            < self.local_certificate.not_valid_after_utc
        ):
            raise AuthenticationError("Local certificate is outside its validity period")
        check = getattr(self._keys, "check_active", None)
        if check is not None:
            check()

    @property
    def credential_expiration(self):
        return min(
            self.local_certificate.not_valid_after_utc.timestamp(),
            getattr(self._keys, "expires_at", float("inf")),
        )

    def subscribe_credentials(self, callback):
        # Optional local acceleration only. Authoritative checks run in bounded workers.
        subscribe = getattr(self._keys, "subscribe_local", None)
        if subscribe is None:
            return lambda: None
        from .identity import spki_pin

        return subscribe(spki_pin(self.local_certificate), callback)

    def authenticate(self, connection: SSL.Connection) -> tuple[PeerIdentity, NegotiatedSecurity]:
        """Validate this connection once and return its identity/security snapshot atomically."""
        # Existing providers may impose additional policy in security(). Preserve it.
        if getattr(self.security, "__func__", None) is not TLSProvider.security:
            return self.verify(connection), self.security(connection)
        identity = self.verify(connection)
        return identity, self._negotiated_security(connection)

    def security(self, connection: SSL.Connection) -> NegotiatedSecurity:
        # Standalone callers still receive full authentication; no unverified cache exists.
        self.verify(connection)
        return self._negotiated_security(connection)

    def _negotiated_security(self, connection: SSL.Connection) -> NegotiatedSecurity:
        group, cipher = connection.get_group_name(), connection.get_cipher_name()
        if group is None or cipher is None:
            raise AuthenticationError("Negotiated TLS parameters are unavailable")
        return NegotiatedSecurity(
            self.policy.version,
            self.policy.revision,
            self.policy.authentication.value,
            connection.get_protocol_version_name(),
            group,
            cipher,
            self.capabilities.backend,
        )
