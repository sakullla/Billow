use super::*;

// Synthetic ClientHello packets protected independently with Python cryptography
// AESGCM, AES-ECB and HKDFExpand. The DCIDs are public RFC 9001/9369 examples.
const DRAFT29: &str = concat!(
    "c5ff00001d088394c8f03e5157080000406085bacc20333f9fcf76e5748678a7e83f6dfc56c6d83ba64ee1ecebd9b597",
    "c2746f2298b58a000df45b469532ca104eddb06026e99954cd86f401cd9e921e2c692433b88c0eba0380f410fba47265",
    "44b356949710d99f21384878c24f117b9280",
);
const V1: &str = concat!(
    "c100000001088394c8f03e51570800004060bc46b451919b7ca360c0a54f94c48b73c6241718f7a15b1b16bf79af7f88",
    "3514a11a62fc775e106b44620827fb13e5e574e90274d71ae3b974a7d9d08b3178143caa5057898c6aed930b39ec11aa",
    "50dbb0e140b5f4112f27d5c980503dc328f2",
);
const V2: &str = concat!(
    "dd6b3343cf088394c8f03e5157080000406015d4ec9e25685f297592d0e8f3ae1a1565f3962db9fa8be657785f5e63b1",
    "9f29bb712e6ff6318cf91585913d307c7a1999ab0e359cd39f15dd65a444ad70985e5e98c1c44e53ff99d1e529d7d287",
    "fe63ad222500199c9416898243cde4a22de6",
);
const V1_HEAD: &str = concat!(
    "c600000001088394c8f03e51570800002c850946b406db9a7ce424c0a64e97c58c72c5251819f4a05c1a15be66d8eec2",
    "d893023cc81c8bfab4eb487c2a",
);
const V1_TAIL: &str = concat!(
    "c400000001088394c8f03e5157080000404c0cbe6c2e9cb20897d3dcf2c989b22564ff3f787b9795bcf7600a97e12555",
    "e54204d939d8c6f84b54b787903d2b3451838932706ae8aceabd7b341e7dcc926705409d8214d11a7deeb91fd90d",
);
const V1_CONFLICT: &str = concat!(
    "c000000001088394c8f03e5157080000404c622cd1a5be73d9788e47fc062cac5c6d34a8fa1ffc6293ebd5c0e266b2c8",
    "b23a7f2e23307cdb975a2bf0aad513260adbb66b7cd131e1917416c3267748e33b2b69254e05e54215d632841c21",
);
const V1_CLOSE_ACK: &str = concat!(
    "c800000001088394c8f03e515708000027c241b611da9a7ca027c3a74f95c68877c33e1016fcc43b38e9d70e4c9bfd88",
    "332303fbdcdfb37c",
);
const V1_NO_SNI: &str = concat!(
    "c400000001088394c8f03e5157080000404a4446b427db9a7c9124c0a64e97c58c72c5251819f4a05c1a15be66ae7c89",
    "3215a21b6dfd745f176a47631727f902f7e575e90568fc31e0b875a0b5e251137e928ead1f8043e14c298a01",
);
const V1_SERVER: &str = concat!(
    "c200000001088394c8f03e5157080000406092ae3079fa1a5ca9d4f1085fddb8343fbd2eecdc402e6336972a222a96e5",
    "9070802338f5eb494857f7050de87c15ffcd748f2a47818346b4c76e734bb73d9add358b36504239b0c04792408591a7",
    "9a28959a578196cca2a58243bc1409edfe6d",
);
const V1_TOO_FAR: &str =
    "c100000001088394c8f03e515708000018d2463410da9a7da2e69748779450214e463ee0dd6f37ef82";
const V1_BIG_HELLO: &str =
    "cc00000001088394c8f03e5157080000189346b415db9b7ca38ec8f76313b05ee1e6e2a0140bd612ed";
const V1_RETRY_HEAD: &str = "cc00000001088394c8f03e51570800001ebfa4f0accb3da3e2f2cde864e0cf2e13572c2afe8d711f27729e8e267490";
const V1_RETRY_TAIL: &str = concat!(
    "cf0000000108f067a5502a4262b500004049d9c7e4ffbd363d45356cd48d4c0ae1122c73f6bb07e501300136f0c064c1",
    "91c0ea4f321552e947fcce55eaee6ebcb2f5492fa003b7119db4fb72b9143abced87ed027dba2c6a7ab70d",
);
const V1_OLD_MIDDLE: &str = concat!(
    "c800000001088394c8f03e515708000020c1b734f68b06388d4d53615388b21ccc6c5adfb23278331a2db0799c1c904a",
    "13",
);
const V1_NEW_MIDDLE: &str = concat!(
    "c300000001088394c8f03e5157080000205e900115dac4577430a2a7a55564c4186d8c3cd4f0cf183204e772dccfdc6c",
    "8e",
);

fn wire(fixture: &str) -> Vec<u8> {
    hex::decode(fixture).unwrap()
}

// Encrypted ClientHello prefixes using the published RFC 9001 A.1 keys.
// Their declared 20 KiB padding remains off the wire.
const V1_EARLY_NAME_HEAD: &str = concat!(
    "c100000001088394c8f03e515708000040589f3346b451989b7cf36dc0a54f94c48b73c6241718f7a15b1b16bf79af7f",
    "883514a11a62fc775e106b44620827fb13e5e574e95277d71ae3b974a7d9d08b3179143daa50509d81623fa88751d0a2",
    "77d7377677d046a40dff",
);
const V1_EARLY_NAME_TAIL: &str = concat!(
    "c700000001088394c8f03e51570800001e78276c7ae9b46af7aeabcfbef3c9807b5233337753f074c574d2bd72e1a5",
);
const V1_LONG_SESSION_ID: &str = concat!(
    "cc00000001088394c8f03e51570800003c007446b436db9a2ce924c0a64e97c58c72c5251819f4a05c1a15be66ae7c89",
    "3215a21b6dfd745f176a4763367dfdd0bab16248b816c328be7243f9bd",
);
const V1_ODD_CIPHERS: &str = concat!(
    "c100000001088394c8f03e51570800003e355946b438db9a2ce924c0a64e97c58c72c5251819f4a05c1a15be66ae7c89",
    "3215a21b6dfd745f176a47631727f82aa0aa4ee5683e1833f4fab2a034b689",
);
const V1_BAD_EXTENSIONS_LENGTH: &str = concat!(
    "c100000001088394c8f03e51570800004044008546b43edb9a2ce924c0a64e97c58c72c5251819f4a05c1a15be66ae7c",
    "893215a21b6dfd745f176a47631727f902f7e575e9120153d9beaf7900f9bba92c8f7b7af64d",
);
const V1_SNI_VECTOR_MISMATCH: &str = concat!(
    "c000000001088394c8f03e515708000040511bac46b42ddb9a2ce924c0a64e97c58c72c5251819f4a05c1a15be66ae7c",
    "893215a21b6dfd745f176a47631727f902f7e575b91d68fc31e0b875a0ddd08b216915473796612b5870642f7bd5befe",
    "1e3a16",
);
const V1_SNI_NAME_OVERFLOW: &str = concat!(
    "cb00000001088394c8f03e51570800004054051346b42edb9a2ce924c0a64e97c58c72c5251819f4a05c1a15be66ae7c",
    "893215a21b6dfd745f176a47631727f902f7e575b91d68fc31e0b875a0ddd08b21691a3355afcd74ea2b3f353b62832e",
    "4291a01fc0f5",
);
const V1_DOTTED_SNI: &str = concat!(
    "ce00000001088394c8f03e5157080000406169ce46b451919b7cf36cc0a54f94c48b73c6241718f7a15b1b16bf79af7f",
    "883514a11a62fc775e106b44620827fb13e5e574e95248d71ae3b974a7d9d08b3178143caa50579d8162e3cd0224a31f",
    "b55190ed03ceeda3e2d2b0b54d6f52123fa60a",
);
const V1_LAST_EXTENSION_WITHOUT_SNI: &str = concat!(
    "c800000001088394c8f03e5157080000404f2bde46b42bdb9a2c9524c0a64e97c58c72c5251819f4a05c1a15be66ae7c",
    "893215a21b6dfd745f176a47631727f902f7e575b90968fc31e0b875a0ddc5db31383bd356167db6e34c51c10ec09d11",
    "92",
);

#[test]
fn returns_a_complete_server_name_before_client_hello_padding_arrives() {
    let mut sniffer = InitialSniffer::default();
    assert_eq!(
        sniffer.inspect(&wire(V1_EARLY_NAME_HEAD)),
        InitialInspection::Pending
    );
    assert_eq!(
        sniffer.inspect(&wire(V1_EARLY_NAME_TAIL)),
        InitialInspection::Host("example.com".into())
    );
}

#[test]
fn stops_on_malformed_authenticated_client_hello_prefixes() {
    for (field, packet) in [
        ("session ID", V1_LONG_SESSION_ID),
        ("cipher list", V1_ODD_CIPHERS),
        ("extensions vector", V1_BAD_EXTENSIONS_LENGTH),
        ("SNI vector", V1_SNI_VECTOR_MISMATCH),
        ("SNI entry", V1_SNI_NAME_OVERFLOW),
        ("terminal dot", V1_DOTTED_SNI),
        ("missing SNI", V1_LAST_EXTENSION_WITHOUT_SNI),
    ] {
        assert_eq!(
            InitialSniffer::default().inspect(&wire(packet)),
            InitialInspection::Stop,
            "{field}"
        );
    }
}

fn host() -> InitialInspection {
    InitialInspection::Host("quic.example".into())
}

#[test]
fn reads_authenticated_client_initials_for_all_reference_versions() {
    for packet in [DRAFT29, V1, V2] {
        assert_eq!(InitialSniffer::default().inspect(&wire(packet)), host());
    }
}

#[test]
fn assembles_out_of_order_duplicate_and_overlapping_fragments() {
    let mut sniffer = InitialSniffer::default();
    for packet in [V1_TAIL, V1_TAIL] {
        assert_eq!(sniffer.inspect(&wire(packet)), InitialInspection::Pending);
    }
    assert_eq!(sniffer.inspect(&wire(V1_HEAD)), host());

    let mut sniffer = InitialSniffer::default();
    assert_eq!(sniffer.inspect(&wire(V1_HEAD)), InitialInspection::Pending);
    assert_eq!(sniffer.inspect(&wire(V1_CONFLICT)), InitialInspection::Stop);
}

#[test]
fn walks_coalesced_packet_boundaries() {
    // Coalesced Handshake (the sniffer skips the protected payload) and short
    // header delimiters must leave both Initial CRYPTO fragments intact.
    let handshake = wire("e000000001088394c8f03e5157080003010203");
    let mut datagram = wire(V1_TAIL);
    datagram.extend(handshake);
    datagram.extend(wire(V1_HEAD));
    datagram.extend([0x40, 0x12, 0x34]);
    assert_eq!(InitialSniffer::default().inspect(&datagram), host());
}

#[test]
fn authenticates_with_the_correct_packet_number_across_retry_epochs() {
    // PN 127 in the first epoch, truncated PN 0 (decoded as 256) after
    // Retry. The middle fragment can arrive in either epoch, including
    // a later packet still encrypted under Retry keys after the header DCID changes.
    for packet in [V1_OLD_MIDDLE, V1_NEW_MIDDLE] {
        let mut sniffer = InitialSniffer::default();
        for fragment in [V1_RETRY_HEAD, V1_RETRY_TAIL] {
            assert_eq!(sniffer.inspect(&wire(fragment)), InitialInspection::Pending);
        }
        assert_eq!(sniffer.inspect(&wire(packet)), host());
    }
}

#[test]
fn failed_authentication_cannot_supply_or_overwrite_stream_bytes() {
    let mut sniffer = InitialSniffer::default();
    assert_eq!(
        sniffer.inspect(&wire(V1_SERVER)),
        InitialInspection::Pending
    );
    assert_eq!(sniffer.inspect(&wire(V1_HEAD)), InitialInspection::Pending);
    let mut tampered = wire(V1_CONFLICT);
    *tampered.last_mut().unwrap() ^= 1;
    assert_eq!(sniffer.inspect(&tampered), InitialInspection::Pending);
    assert_eq!(sniffer.inspect(&wire(V1_TAIL)), host());
}

#[test]
fn stops_on_non_quic_malformed_headers_and_missing_sni() {
    for data in [&b""[..], b"not quic", &[0xc0, 0, 0, 0, 0]] {
        assert_eq!(
            InitialSniffer::default().inspect(data),
            InitialInspection::Stop
        );
    }
    let packet = wire(V1);
    for len in 0..packet.len() {
        assert_eq!(
            InitialSniffer::default().inspect(&packet[..len]),
            InitialInspection::Stop
        );
    }
    assert_eq!(
        InitialSniffer::default().inspect(&wire(V1_NO_SNI)),
        InitialInspection::Stop
    );
}

#[test]
fn accepts_legal_initial_control_frames_and_rejects_invalid_frames() {
    assert_eq!(
        InitialSniffer::default().inspect(&wire(V1_CLOSE_ACK)),
        InitialInspection::Pending
    );
    let mut crypto = CryptoStream::default();
    assert!(crypto.read_frames(&[0x08]).is_none()); // STREAM
    assert!(crypto.read_frames(&[0x06, 0x00, 0x02, 0xff]).is_none()); // truncated CRYPTO
    assert!(crypto.read_frames(&[0x02, 0, 0, 0x7f, 0xff, 0]).is_none()); // impossible ACK range count
}

#[test]
fn caps_stream_storage_and_client_hello_length() {
    let mut crypto = CryptoStream::default();
    assert!(crypto.add_fragment(MAX_CRYPTO_BYTES - 1, &[1]).is_some());
    assert!(crypto.data.capacity() <= MAX_CRYPTO_BYTES);
    assert!(crypto.received.capacity() <= MAX_CRYPTO_BYTES / 64);
    assert_eq!(crypto.inspect(), InitialInspection::Pending);
    assert!(crypto.add_fragment(MAX_CRYPTO_BYTES, &[1]).is_none());

    for packet in [V1_TOO_FAR, V1_BIG_HELLO] {
        assert_eq!(
            InitialSniffer::default().inspect(&wire(packet)),
            InitialInspection::Stop
        );
    }
}

#[test]
fn caps_decryption_work_with_datagram_bytes_and_packet_count() {
    let oversized = vec![0; MAX_DATAGRAM_BYTES + 1];
    assert_eq!(
        InitialSniffer::default().inspect(&oversized),
        InitialInspection::Stop
    );

    let packet = wire(V1_CLOSE_ACK);
    let mut sniffer = InitialSniffer::default();
    for _ in 1..MAX_PACKETS {
        assert_eq!(sniffer.inspect(&packet), InitialInspection::Pending);
    }
    assert_eq!(sniffer.inspect(&packet), InitialInspection::Stop);

    let mut sniffer = InitialSniffer::default();
    sniffer.bytes_left = packet.len() - 1;
    assert_eq!(sniffer.inspect(&packet), InitialInspection::Stop);

    let mut sniffer = InitialSniffer::default();
    sniffer.bytes_left = packet.len();
    assert_eq!(sniffer.inspect(&packet), InitialInspection::Stop);

    let initial = wire(V1);
    let mut sniffer = InitialSniffer::default();
    sniffer.bytes_left = initial.len();
    sniffer.packets_left = 1;
    assert_eq!(sniffer.inspect(&initial), host());
}
