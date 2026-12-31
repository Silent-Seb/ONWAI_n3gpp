//! What the `onwai-n3gpp` command does, as a library so that it can be tested.
#![forbid(unsafe_code)]

pub mod capture;
pub mod keys;
pub mod print;
pub mod sample;
pub mod session;

/// Lower-case hexadecimal.
pub fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

/// Hexadecimal digits, with any white space between them.
pub fn parse_hex(text: &str) -> Result<Vec<u8>, String> {
    let digits: Vec<u8> = text
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| c.to_digit(16).map(|d| d as u8))
        .collect::<Option<_>>()
        .ok_or("not hexadecimal")?;
    if !digits.len().is_multiple_of(2) {
        return Err("odd number of hexadecimal digits".into());
    }
    Ok(digits.chunks(2).map(|c| c[0] << 4 | c[1]).collect())
}
