pub mod client;
pub mod discovery;
pub mod http;
pub mod mock_controller;
pub mod packet;
pub mod stun;

pub use client::{
    build_inform_payload, build_inform_payload_with_telemetry, InformAction, InformClient,
    InformCommandDecision, InformResponse, InformSessionState,
};
pub use discovery::{
    build_discovery_packet, listen_and_respond_discovery, parse_discovery_packet,
    probe_lan_devices, DiscoveredDevice, DiscoveryError, DISCOVERY_PORT,
};
pub use mock_controller::{MockControllerHandle, MockUnifiController};
pub use packet::{
    decode_packet, default_adopt_key, encode_packet, InformPacket, InformPacketError,
    FLAG_ENCRYPTED, FLAG_GCM, FLAG_SNAPPY, FLAG_ZLIB, HEADER_LEN, MAGIC_TNBU,
};
pub use stun::{build_binding_request, is_stun_message, send_stun_wakeup, StunClient};
