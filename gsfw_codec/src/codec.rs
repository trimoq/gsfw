use gsfw_api::Message;

use crate::CodecError;

#[derive(Default)]
pub struct Codec {}
impl Codec {
    pub fn new() -> Self {
        Codec {}
    }
    pub fn encode(&self, msg: &Message) -> Result<Vec<u8>, CodecError> {
        rmp_serde::encode::to_vec(msg).map_err(CodecError::Encode)
    }
    pub fn decode(&self, bytes: &[u8]) -> Result<Message, CodecError> {
        rmp_serde::from_slice(bytes).map_err(CodecError::Decode)
    }
}

/**
 * A few basic tests to ensure the chosen encoding supports all our desired data types
 */
#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use gsfw_api::{
        FirewallChangeAction, FirewallChangeRequest, FirewallChangeResponse, FirewallChangeStatus,
        FirewallStatusResponse, FirewallStatusResponseEntry,
    };

    use super::*;

    fn round_trip_test(original_message: Message) {
        let codec = Codec {};
        let encoded_bytes = codec
            .encode(&original_message)
            .expect("Encoding should not fail");
        assert!(
            !encoded_bytes.is_empty(),
            "Encoded bytes should not be empty"
        );

        let decoded_message = codec
            .decode(&encoded_bytes)
            .expect("Decoding should not fail");
        assert_eq!(
            original_message, decoded_message,
            "Round-trip failed: original and decoded messages do not match"
        );
    }

    #[test]
    fn test_codec_with_ipv4() {
        let msg = Message::FirewallChangeRequest(FirewallChangeRequest {
            action: FirewallChangeAction::Open,
            name: "minecraft".to_string(),
            ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
        });
        round_trip_test(msg);
    }
    #[test]
    fn test_codec_with_ipv6() {
        let msg = Message::FirewallChangeRequest(FirewallChangeRequest {
            action: FirewallChangeAction::Open,
            name: "minecraft".to_string(),
            ip: IpAddr::V6("fd30:58e4:8cb6::1".parse().unwrap()),
        });
        round_trip_test(msg);
    }

    #[test]
    fn test_encode_decode_firewall_change_response_err() {
        let msg = Message::FirewallChangeResponse(FirewallChangeResponse {
            status: FirewallChangeStatus::Err("Rule already exists".to_string()),
        });
        round_trip_test(msg);
    }

    #[test]
    fn test_encode_decode_firewall_status_response_with_entries() {
        let msg = Message::FirewallStatusResponse(FirewallStatusResponse {
            entries: vec![
                FirewallStatusResponseEntry {
                    name: "minecraft".to_string(),
                    ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                },
                FirewallStatusResponseEntry {
                    name: "valheim".to_string(),
                    ip: IpAddr::V6("fe80::5067:d6ff:feae:242b".parse().unwrap()),
                },
            ],
        });
        round_trip_test(msg);
    }

    #[test]
    fn test_decode_error_for_malformed_bytes() {
        let codec = Codec {};
        let malformed_bytes = vec![0x01, 0xFF, 0x00];
        let result = codec.decode(&malformed_bytes);
        assert!(result.is_err());
        match result.unwrap_err() {
            CodecError::Decode(_) => assert!(true),
            _ => panic!("Expected a Decode error"),
        }
    }
}
