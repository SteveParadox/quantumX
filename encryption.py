"""
Post-Quantum Hybrid Cryptography Handshake Protocol Extension
Implements handshake lifecycle, message sequencing, failure semantics,
version negotiation, and transport binding.
"""

import enum
import time
from typing import Optional, Callable, Any
from dataclasses import dataclass, field

# Assumes the original code is imported or available
# from pq_crypto import HybridPQKeyManager, hybrid_encrypt, hybrid_decrypt, etc.

# -----------------------------
# VERSION NEGOTIATION
# -----------------------------
PROTOCOL_VERSIONS = {
    "2.1": {
        "kex_algorithms": ["x25519-kyber"],
        "signature_algorithms": ["ed25519"],
        "kem_algorithms": ["kyber768"],
        "features": ["replay_protection", "counter_based_ordering"]
    },
    "2.0": {
        "kex_algorithms": ["x25519-kyber"],
        "signature_algorithms": ["ed25519"],
        "kem_algorithms": ["kyber512"],
        "features": ["replay_protection"]
    }
}

def negotiate_version(client_versions: list[str], 
                     server_versions: list[str]) -> Optional[str]:
    """
    Negotiate protocol version using highest mutually supported version.
    Returns None if no common version exists.
    """
    client_set = set(client_versions)
    server_set = set(server_versions)
    common = client_set & server_set
    
    if not common:
        return None
    
    # Sort by version number (assuming semantic versioning)
    sorted_versions = sorted(common, key=lambda v: [int(x) for x in v.split(".")], 
                            reverse=True)
    return sorted_versions[0]

def get_version_capabilities(version: str) -> dict:
    """Get capabilities for a specific protocol version."""
    return PROTOCOL_VERSIONS.get(version, {})

# -----------------------------
# HANDSHAKE STATE MACHINE
# -----------------------------
class HandshakeState(enum.Enum):
    """States in the handshake lifecycle."""
    INIT = "init"
    CLIENT_HELLO_SENT = "client_hello_sent"
    SERVER_HELLO_RECEIVED = "server_hello_received"
    CLIENT_KEY_EXCHANGE_SENT = "client_key_exchange_sent"
    SERVER_KEY_EXCHANGE_RECEIVED = "server_key_exchange_received"
    CLIENT_FINISHED_SENT = "client_finished_sent"
    SERVER_FINISHED_RECEIVED = "server_finished_received"
    ESTABLISHED = "established"
    FAILED = "failed"
    CLOSED = "closed"

class HandshakeRole(enum.Enum):
    """Role in the handshake."""
    CLIENT = "client"
    SERVER = "server"

class MessageType(enum.Enum):
    """Protocol message types."""
    CLIENT_HELLO = "client_hello"
    SERVER_HELLO = "server_hello"
    CLIENT_KEY_EXCHANGE = "client_key_exchange"
    SERVER_KEY_EXCHANGE = "server_key_exchange"
    CLIENT_FINISHED = "client_finished"
    SERVER_FINISHED = "server_finished"
    APPLICATION_DATA = "application_data"
    ALERT = "alert"
    HEARTBEAT = "heartbeat"

class AlertLevel(enum.Enum):
    """Alert severity levels."""
    WARNING = "warning"
    FATAL = "fatal"

class AlertType(enum.Enum):
    """Alert types for failure semantics."""
    CLOSE_NOTIFY = "close_notify"
    UNEXPECTED_MESSAGE = "unexpected_message"
    BAD_RECORD_MAC = "bad_record_mac"
    DECRYPTION_FAILED = "decryption_failed"
    HANDSHAKE_FAILURE = "handshake_failure"
    BAD_CERTIFICATE = "bad_certificate"
    UNSUPPORTED_VERSION = "unsupported_version"
    PROTOCOL_VERSION = "protocol_version"
    INTERNAL_ERROR = "internal_error"
    REPLAY_DETECTED = "replay_detected"
    COUNTER_MISMATCH = "counter_mismatch"

@dataclass
class HandshakeMessage:
    """Base handshake message structure."""
    msg_type: MessageType
    sequence: int
    timestamp: int
    session_id: str
    payload: dict
    signature: Optional[bytes] = None

@dataclass
class Alert:
    """Alert message for error handling."""
    level: AlertLevel
    alert_type: AlertType
    description: str
    timestamp: int = field(default_factory=lambda: int(time.time()))

# -----------------------------
# TRANSPORT BINDING
# -----------------------------
class TransportBinding:
    """
    Abstract transport binding interface.
    Subclass this to implement specific transports (TCP, UDP, WebSocket, etc.)
    """
    
    def send(self, data: bytes, dest: Any) -> bool:
        """Send data to destination. Returns True on success."""
        raise NotImplementedError
    
    def receive(self, timeout: Optional[float] = None) -> Optional[tuple[bytes, Any]]:
        """Receive data. Returns (data, source) or None on timeout."""
        raise NotImplementedError
    
    def close(self):
        """Close the transport."""
        raise NotImplementedError

class MockTransport(TransportBinding):
    """Mock transport for testing."""
    
    def __init__(self):
        self.send_queue = []
        self.recv_queue = []
    
    def send(self, data: bytes, dest: Any) -> bool:
        self.send_queue.append((data, dest))
        return True
    
    def receive(self, timeout: Optional[float] = None) -> Optional[tuple[bytes, Any]]:
        if self.recv_queue:
            return self.recv_queue.pop(0)
        return None
    
    def inject_message(self, data: bytes, source: Any):
        """Test helper to inject messages."""
        self.recv_queue.append((data, source))
    
    def close(self):
        self.send_queue.clear()
        self.recv_queue.clear()

# -----------------------------
# MESSAGE SEQUENCING
# -----------------------------
class MessageSequencer:
    """
    Manages message ordering and sequence validation.
    Ensures messages arrive in the correct order.
    """
    
    def __init__(self):
        self.send_sequence = 0
        self.recv_sequence = 0
        self.out_of_order_buffer = {}
        self.max_out_of_order = 10
    
    def get_next_send_sequence(self) -> int:
        """Get next sequence number for outgoing messages."""
        seq = self.send_sequence
        self.send_sequence += 1
        return seq
    
    def validate_recv_sequence(self, seq: int) -> bool:
        """
        Validate received sequence number.
        Handles out-of-order delivery within bounds.
        """
        if seq == self.recv_sequence:
            self.recv_sequence += 1
            # Check if buffered messages can now be processed
            while self.recv_sequence in self.out_of_order_buffer:
                del self.out_of_order_buffer[self.recv_sequence]
                self.recv_sequence += 1
            return True
        elif seq > self.recv_sequence:
            # Future message - buffer it if within bounds
            if seq - self.recv_sequence <= self.max_out_of_order:
                self.out_of_order_buffer[seq] = True
                return True
            return False
        else:
            # Old message - reject
            return False
    
    def reset(self):
        """Reset sequencer state."""
        self.send_sequence = 0
        self.recv_sequence = 0
        self.out_of_order_buffer.clear()

# -----------------------------
# HANDSHAKE SESSION
# -----------------------------
class HandshakeSession:
    """
    Manages a complete handshake session lifecycle.
    """
    
    def __init__(self, 
                 role: HandshakeRole,
                 my_keys: 'HybridPQKeyManager',
                 transport: TransportBinding,
                 supported_versions: list[str] = None,
                 session_timeout: int = 300):
        self.role = role
        self.my_keys = my_keys
        self.transport = transport
        self.supported_versions = supported_versions or ["2.1", "2.0"]
        self.session_timeout = session_timeout
        
        # Session state
        self.state = HandshakeState.INIT
        self.session_id = None
        self.negotiated_version = None
        self.peer_keys = None
        self.peer_ed25519_pub_b64 = None
        
        # Message sequencing
        self.sequencer = MessageSequencer()
        
        # Timing and replay protection
        self.handshake_start_time = None
        self.last_activity = time.time()
        
        # Counter tracking for application data
        self.send_counter = 0
        self.recv_counter_cache = {}
        
        # State transition callbacks
        self.on_state_change: Optional[Callable[[HandshakeState, HandshakeState], None]] = None
        self.on_alert: Optional[Callable[[Alert], None]] = None
        self.on_established: Optional[Callable[[], None]] = None
    
    def _transition_state(self, new_state: HandshakeState):
        """Transition to a new state with validation."""
        old_state = self.state
        
        # Validate state transition
        valid_transitions = {
            HandshakeState.INIT: [HandshakeState.CLIENT_HELLO_SENT, HandshakeState.FAILED],
            HandshakeState.CLIENT_HELLO_SENT: [HandshakeState.SERVER_HELLO_RECEIVED, HandshakeState.FAILED],
            HandshakeState.SERVER_HELLO_RECEIVED: [HandshakeState.CLIENT_KEY_EXCHANGE_SENT, HandshakeState.FAILED],
            HandshakeState.CLIENT_KEY_EXCHANGE_SENT: [HandshakeState.SERVER_KEY_EXCHANGE_RECEIVED, HandshakeState.FAILED],
            HandshakeState.SERVER_KEY_EXCHANGE_RECEIVED: [HandshakeState.CLIENT_FINISHED_SENT, HandshakeState.FAILED],
            HandshakeState.CLIENT_FINISHED_SENT: [HandshakeState.SERVER_FINISHED_RECEIVED, HandshakeState.FAILED],
            HandshakeState.SERVER_FINISHED_RECEIVED: [HandshakeState.ESTABLISHED, HandshakeState.FAILED],
            HandshakeState.ESTABLISHED: [HandshakeState.CLOSED, HandshakeState.FAILED],
            HandshakeState.FAILED: [HandshakeState.CLOSED],
            HandshakeState.CLOSED: []
        }
        
        if new_state not in valid_transitions.get(old_state, []):
            raise RuntimeError(f"Invalid state transition: {old_state} -> {new_state}")
        
        self.state = new_state
        self.last_activity = time.time()
        
        if self.on_state_change:
            self.on_state_change(old_state, new_state)
        
        if new_state == HandshakeState.ESTABLISHED and self.on_established:
            self.on_established()
    
    def _send_alert(self, level: AlertLevel, alert_type: AlertType, description: str):
        """Send an alert message."""
        alert = Alert(level=level, alert_type=alert_type, description=description)
        
        if self.on_alert:
            self.on_alert(alert)
        
        # In a real implementation, serialize and send the alert
        print(f"[ALERT {self.role.value}] {level.value}: {alert_type.value} - {description}")
        
        if level == AlertLevel.FATAL:
            self._transition_state(HandshakeState.FAILED)
    
    def _check_timeout(self):
        """Check if session has timed out."""
        if time.time() - self.last_activity > self.session_timeout:
            self._send_alert(AlertLevel.FATAL, AlertType.INTERNAL_ERROR, 
                           "Session timeout")
            return True
        return False
    
    def initiate_handshake(self, peer_address: Any) -> bool:
        """
        Initiate handshake as client.
        Returns True if CLIENT_HELLO sent successfully.
        """
        if self.role != HandshakeRole.CLIENT:
            raise RuntimeError("Only client can initiate handshake")
        
        if self.state != HandshakeState.INIT:
            raise RuntimeError(f"Cannot initiate from state {self.state}")
        
        self.handshake_start_time = time.time()
        self.session_id = f"session_{int(time.time())}_{id(self)}"
        
        # Create CLIENT_HELLO message
        client_hello = {
            "msg_type": MessageType.CLIENT_HELLO.value,
            "sequence": self.sequencer.get_next_send_sequence(),
            "timestamp": int(time.time()),
            "session_id": self.session_id,
            "supported_versions": self.supported_versions,
            "supported_kex": ["x25519-kyber"],
            "client_random": "random_bytes_here",  # Should be actual random bytes
            "client_ed25519_pub": "base64_encoded_pub_key"  # Actual public key
        }
        
        # In real implementation, serialize and send
        print(f"[CLIENT] Sending CLIENT_HELLO for session {self.session_id}")
        
        self._transition_state(HandshakeState.CLIENT_HELLO_SENT)
        return True
    
    def is_established(self) -> bool:
        """Check if handshake is complete and session is established."""
        return self.state == HandshakeState.ESTABLISHED
    
    def close(self, notify_peer: bool = True):
        """Close the handshake session."""
        if notify_peer and self.state not in [HandshakeState.CLOSED, HandshakeState.FAILED]:
            self._send_alert(AlertLevel.WARNING, AlertType.CLOSE_NOTIFY, 
                           "Closing session")
        
        self._transition_state(HandshakeState.CLOSED)
        self.transport.close()

# -----------------------------
# FAILURE SEMANTICS & RECOVERY
# -----------------------------
class FailureHandler:
    """
    Handles failure scenarios with appropriate recovery strategies.
    """
    
    def __init__(self, max_retries: int = 3, retry_delay: float = 1.0):
        self.max_retries = max_retries
        self.retry_delay = retry_delay
        self.retry_count = {}
    
    def should_retry(self, session_id: str, error_type: AlertType) -> bool:
        """
        Determine if an error should trigger a retry.
        """
        # Don't retry fatal protocol errors
        non_retryable = {
            AlertType.BAD_CERTIFICATE,
            AlertType.UNSUPPORTED_VERSION,
            AlertType.BAD_RECORD_MAC
        }
        
        if error_type in non_retryable:
            return False
        
        count = self.retry_count.get(session_id, 0)
        return count < self.max_retries
    
    def record_retry(self, session_id: str):
        """Record a retry attempt."""
        self.retry_count[session_id] = self.retry_count.get(session_id, 0) + 1
    
    def get_retry_count(self, session_id: str) -> int:
        """Get current retry count for a session."""
        return self.retry_count.get(session_id, 0)
    
    def reset(self, session_id: str):
        """Reset retry count for a session."""
        self.retry_count.pop(session_id, None)

# -----------------------------
# EXAMPLE USAGE
# -----------------------------
def example_handshake_lifecycle():
    """
    Demonstrates the complete handshake lifecycle.
    """
    from pq_crypto import HybridPQKeyManager  # Assuming original module
    
    # Create key managers
    client_keys = HybridPQKeyManager()
    server_keys = HybridPQKeyManager()
    
    # Create transports
    client_transport = MockTransport()
    server_transport = MockTransport()
    
    # Create handshake sessions
    client_session = HandshakeSession(
        role=HandshakeRole.CLIENT,
        my_keys=client_keys,
        transport=client_transport,
        supported_versions=["2.1", "2.0"]
    )
    
    server_session = HandshakeSession(
        role=HandshakeRole.SERVER,
        my_keys=server_keys,
        transport=server_transport,
        supported_versions=["2.1"]
    )
    
    # Set up callbacks
    def on_client_state_change(old: HandshakeState, new: HandshakeState):
        print(f"Client: {old.value} -> {new.value}")
    
    def on_server_state_change(old: HandshakeState, new: HandshakeState):
        print(f"Server: {old.value} -> {new.value}")
    
    client_session.on_state_change = on_client_state_change
    server_session.on_state_change = on_server_state_change
    
    # Initiate handshake
    print("\n=== Starting Handshake ===")
    client_session.initiate_handshake(peer_address="server:8080")
    
    # Version negotiation
    negotiated = negotiate_version(["2.1", "2.0"], ["2.1"])
    print(f"\nNegotiated version: {negotiated}")
    capabilities = get_version_capabilities(negotiated)
    print(f"Capabilities: {capabilities}")
    
    # Check session state
    print(f"\nClient state: {client_session.state.value}")
    print(f"Is established: {client_session.is_established()}")
    
    # Demonstrate failure handling
    failure_handler = FailureHandler(max_retries=3)
    session_id = client_session.session_id
    
    if failure_handler.should_retry(session_id, AlertType.INTERNAL_ERROR):
        failure_handler.record_retry(session_id)
        print(f"\nRetry count: {failure_handler.get_retry_count(session_id)}")
    
    # Close sessions
    client_session.close(notify_peer=True)
    server_session.close(notify_peer=True)
    
    print("\n=== Handshake Complete ===")

if __name__ == "__main__":
    example_handshake_lifecycle()