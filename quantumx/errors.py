"""Stable error categories; never include peer-controlled data or key material."""


class QuantumXError(Exception):
    """Base class for connection and configuration failures."""


class ConfigurationError(QuantumXError):
    pass


class AuthenticationError(QuantumXError):
    pass


class ProtocolError(QuantumXError):
    pass


class StateError(QuantumXError):
    pass


class TransportError(QuantumXError):
    pass


class ResourceLimitError(QuantumXError):
    pass
