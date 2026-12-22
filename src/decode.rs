//! Data-format decoding model shared by the GUI and the console UI.
//!
//! Given the bytes at the cursor, decode them as unsigned/signed integers
//! (u8/i8, u16/i16, u32/i32, u64/i64, each in LE and BE) and as floats
//! (f32/f64, LE and BE). Signed and float rows show the same two's
//! complement bit pattern in hex and oct.

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodeRow {
    pub format: &'static str,
    pub decimal: String,
    pub hex: String,
    pub oct: String,
}

pub fn integer_row(format: &'static str, raw: u64, signed: Option<i64>, bits: u32) -> DecodeRow {
    let hex_digits = (bits / 4) as usize;
    let oct_digits = bits.div_ceil(3) as usize;
    DecodeRow {
        format,
        decimal: match signed {
            Some(value) => value.to_string(),
            None => raw.to_string(),
        },
        hex: format!("0x{raw:0hex_digits$X}"),
        oct: format!("0o{raw:0oct_digits$o}"),
    }
}

/// Decode the bytes at the cursor as little- and big-endian integers.
/// Signed rows show the same two's-complement bit pattern in hex and oct.
pub fn decode_table(bytes: &[u8]) -> Vec<DecodeRow> {
    let mut rows = Vec::new();
    if bytes.is_empty() {
        return rows;
    }
    let first = bytes[0];
    rows.push(integer_row("u8", first as u64, None, 8));
    rows.push(integer_row("i8", first as u64, Some(first as i8 as i64), 8));

    if bytes.len() >= 2 {
        let pair = [bytes[0], bytes[1]];
        let le = u16::from_le_bytes(pair);
        let be = u16::from_be_bytes(pair);
        rows.push(integer_row("u16 LE", le as u64, None, 16));
        rows.push(integer_row("u16 BE", be as u64, None, 16));
        rows.push(integer_row(
            "i16 LE",
            le as u64,
            Some(i16::from_le_bytes(pair) as i64),
            16,
        ));
        rows.push(integer_row(
            "i16 BE",
            be as u64,
            Some(i16::from_be_bytes(pair) as i64),
            16,
        ));
    }

    if bytes.len() >= 4 {
        let quad = [bytes[0], bytes[1], bytes[2], bytes[3]];
        let le = u32::from_le_bytes(quad);
        let be = u32::from_be_bytes(quad);
        rows.push(integer_row("u32 LE", le as u64, None, 32));
        rows.push(integer_row("u32 BE", be as u64, None, 32));
        rows.push(integer_row(
            "i32 LE",
            le as u64,
            Some(i32::from_le_bytes(quad) as i64),
            32,
        ));
        rows.push(integer_row(
            "i32 BE",
            be as u64,
            Some(i32::from_be_bytes(quad) as i64),
            32,
        ));
    }

    if bytes.len() >= 8 {
        let mut octet = [0u8; 8];
        octet.copy_from_slice(&bytes[..8]);
        let le = u64::from_le_bytes(octet);
        let be = u64::from_be_bytes(octet);
        rows.push(integer_row("u64 LE", le, None, 64));
        rows.push(integer_row("u64 BE", be, None, 64));
        rows.push(integer_row(
            "i64 LE",
            le,
            Some(i64::from_le_bytes(octet)),
            64,
        ));
        rows.push(integer_row(
            "i64 BE",
            be,
            Some(i64::from_be_bytes(octet)),
            64,
        ));
    }

    if bytes.len() >= 4 {
        let quad = [bytes[0], bytes[1], bytes[2], bytes[3]];
        let le = f32::from_le_bytes(quad);
        let be = f32::from_be_bytes(quad);
        rows.push(float_row("f32 LE", le, le.to_bits() as u64));
        rows.push(float_row("f32 BE", be, be.to_bits() as u64));
    }

    if bytes.len() >= 8 {
        let mut octet = [0u8; 8];
        octet.copy_from_slice(&bytes[..8]);
        let le = f64::from_le_bytes(octet);
        let be = f64::from_be_bytes(octet);
        rows.push(float_row64("f64 LE", le, le.to_bits() as u64));
        rows.push(float_row64("f64 BE", be, be.to_bits() as u64));
    }

    rows
}

pub fn float_row(format: &'static str, value: f32, raw: u64) -> DecodeRow {
    DecodeRow {
        format,
        decimal: value.to_string(),
        hex: format!("0x{:0>8X}", raw),
        oct: format!("0o{:0>11o}", raw),
    }
}

pub fn float_row64(format: &'static str, value: f64, raw: u64) -> DecodeRow {
    DecodeRow {
        format,
        decimal: value.to_string(),
        hex: format!("0x{:0>16X}", raw),
        oct: format!("0o{:0>21o}", raw),
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    fn row<'a>(rows: &'a [DecodeRow], format: &str) -> &'a DecodeRow {
        rows
            .iter()
            .find(|row| row.format == format)
            .unwrap_or_else(|| panic!("missing {format} row"))
    }

    #[test]
    fn decode_table_reports_decimal_hex_and_oct_for_endianness() {
        let rows = decode_table(&[0x34, 0x12]);
        let u8 = row(&rows, "u8");
        assert_eq!(
            (u8.decimal.as_str(), u8.hex.as_str(), u8.oct.as_str()),
            ("52", "0x34", "0o064")
        );
        let u16le = row(&rows, "u16 LE");
        assert_eq!(u16le.decimal, "4660");
        assert_eq!(u16le.hex, "0x1234");
        assert_eq!(u16le.oct, "0o011064");
        let u16be = row(&rows, "u16 BE");
        assert_eq!(u16be.decimal, "13330");
        assert_eq!(u16be.hex, "0x3412");
        assert_eq!(u16be.oct, "0o032022");
    }

    #[test]
    fn decode_table_handles_signed_values() {
        let small = decode_table(&[0xFF]);
        let i8_row = row(&small, "i8");
        assert_eq!(i8_row.decimal, "-1");
        assert_eq!(i8_row.hex, "0xFF");
        assert_eq!(i8_row.oct, "0o377");

        let wide = decode_table(&[0xFF; 8]);
        let i64le = row(&wide, "i64 LE");
        assert_eq!(i64le.decimal, "-1");
        assert_eq!(i64le.hex, "0xFFFFFFFFFFFFFFFF");
        assert_eq!(i64le.oct, "0o1777777777777777777777");
        let u64le = row(&wide, "u64 LE");
        assert_eq!(u64le.decimal, "18446744073709551615");
        assert_eq!(u64le.hex, "0xFFFFFFFFFFFFFFFF");
    }

    #[test]
    fn decode_table_handles_float_rows() {
        // 1.0f32 little endian = 00 00 80 3F
        let rows = decode_table(&[0x00, 0x00, 0x80, 0x3F]);
        let f32le = row(&rows, "f32 LE");
        assert_eq!(f32le.decimal, "1");
        assert_eq!(f32le.hex, "0x3F800000");
        assert_eq!(f32le.oct, "0o07740000000");

        // 1.0f64 little endian = 00 00 00 00 00 00 F0 3F
        let rows64 = decode_table(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF0, 0x3F]);
        let f64le = row(&rows64, "f64 LE");
        assert_eq!(f64le.decimal, "1");
        assert_eq!(f64le.hex, "0x3FF0000000000000");
        assert_eq!(f64le.oct, "0o377600000000000000000");
    }
}
