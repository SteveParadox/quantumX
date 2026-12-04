"""TLS is the sole cryptographic protocol. No application key schedule or record cipher."""

from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Protocol

from OpenSSL import SSL, crypto

from .errors import AuthenticationError, ConfigurationError
from .identity import AuthenticationProvider, KeyStore, PeerIdentity, PinnedPeer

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

    def new_connection(self) -> SSL.Connection: ...
    def verify(self, connection: SSL.Connection) -> PeerIdentity: ...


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
    ):
        if not isinstance(role, Role) or not isinstance(peer, PinnedPeer):
            raise ConfigurationError("An explicit role and pinned peer policy are required")
        self.role = role
        self._peer: AuthenticationProvider = peer
        backend = SSL.SSLeay_version(SSL.SSLEAY_VERSION).decode("ascii")
        # OpenSSL >=3.5 introduced the standardized hybrid group. Alternatives,
        # external OQS providers and unrecognized backends are not supported here.
        import re

        version = re.match(r"OpenSSL (\d+)\.(\d+)\.(\d+)", backend)
        if version is None or tuple(map(int, version.groups())) < (3, 5, 0):
            raise ConfigurationError("This provider requires OpenSSL 3.5 or newer")
        self.capabilities = Capabilities(backend)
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
            ctx.load_verify_locations(str(trust_roots))
            store = ctx.get_cert_store()
            if store is None:
                raise ConfigurationError("Certificate store is unavailable")
            flags = crypto.X509StoreFlags.X509_STRICT
            if crl_bundle is not None:
                store.load_locations(str(crl_bundle))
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
            self._context = ctx
        except (SSL.Error, crypto.Error, OSError) as exc:
            raise ConfigurationError("Cannot configure the TLS provider") from exc

    def new_connection(self) -> SSL.Connection:
        conn = SSL.Connection(self._context, None)
        if self.role is Role.CLIENT:
            conn.set_connect_state()
            conn.set_tlsext_host_name(self._peer.name.encode("ascii"))
        else:
            conn.set_accept_state()
        return conn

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
        return self._peer.verify(cert, server_peer=self.role is Role.CLIENT)
