#![no_main]

use libfuzzer_sys::fuzz_target;
use sealmark_core::{
    armor_decode, decode_artifacts, parse_packets, parse_public_key, parse_signature,
    parse_subpackets, verify_all,
};

// Input layout: [key_len: u16 LE][sig_len: u16 LE][key][sig][document].
// The parsers must reject anything malformed with an error, never a panic.
fuzz_target!(|data: &[u8]| {
    let _ = armor_decode(data);
    let _ = parse_subpackets(data);
    if let Ok(packets) = parse_packets(data) {
        for packet in &packets {
            let _ = parse_public_key(&packet.body);
            let _ = parse_signature(&packet.body);
        }
    }

    let Some((header, rest)) = data.split_first_chunk::<4>() else {
        return;
    };
    let key_len = usize::from(u16::from_le_bytes([header[0], header[1]]));
    let sig_len = usize::from(u16::from_le_bytes([header[2], header[3]]));
    if rest.len() < key_len + sig_len {
        return;
    }
    let (key, rest) = rest.split_at(key_len);
    let (sig, document) = rest.split_at(sig_len);

    if let Ok(artifacts) = decode_artifacts(key, sig) {
        let _ = verify_all(document, &artifacts);
    }
});
