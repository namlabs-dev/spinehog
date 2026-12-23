//! Data that must not appear as plain text inside Spinehog's own binaries.
//! Detection rules, their descriptions and marker strings would otherwise make Spinehog
//! (and other antivirus products) report Spinehog itself as malware.

const KEY: &[u8] = b"spinehog-rules-v1";

/// XOR with the build key. Usable in constants, so only the encoded form reaches the binary.
pub const fn encode<const N: usize>(text: &str) -> [u8; N] {
    let src = text.as_bytes();
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        out[i] = src[i] ^ KEY[i % KEY.len()];
        i += 1;
    }
    out
}

pub fn decode(encoded: &[u8]) -> String {
    // black_box keeps the optimiser from storing the decoded text as a constant.
    let encoded = std::hint::black_box(encoded);
    let bytes: Vec<u8> = encoded.iter().enumerate().map(|(i, b)| b ^ KEY[i % KEY.len()]).collect();
    String::from_utf8(bytes).expect("embedded data is corrupted")
}

/// A string literal stored encoded in the binary; evaluates to a `String`.
macro_rules! hidden {
    ($text:literal) => {{
        const LEN: usize = $text.len();
        static ENCODED: [u8; LEN] = $crate::embedded::encode::<LEN>($text);
        $crate::embedded::decode(&ENCODED)
    }};
}
pub(crate) use hidden;

#[cfg(test)]
mod tests {
    #[test]
    fn hidden_text_round_trips() {
        assert_eq!(hidden!("a text longer than the key"), ["a text longer", " than the key"].concat());
    }
}
