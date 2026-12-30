//! Bounds-checked WebAssembly immediate reader.

const MAX_VEC_ITEMS: u32 = 1_000_000;

pub(super) struct Reader<'a> {
    pub(super) bytes: &'a [u8],
    pub(super) pos: usize,
}

impl<'a> Reader<'a> {
    pub(super) fn new(bytes: &'a [u8], pos: usize) -> Self {
        Self { bytes, pos }
    }

    pub(super) fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    pub(super) fn u8(&mut self) -> Result<u8, String> {
        let value = *self
            .bytes
            .get(self.pos)
            .ok_or_else(|| "truncated wasm instruction".to_string())?;
        self.pos += 1;
        Ok(value)
    }

    pub(super) fn bytes(&mut self, len: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| "wasm immediate length overflow".to_string())?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or_else(|| "truncated wasm immediate".to_string())?;
        self.pos = end;
        Ok(slice)
    }

    pub(super) fn u32(&mut self) -> Result<u32, String> {
        let mut result = 0u32;
        for index in 0..5 {
            let byte = self.u8()?;
            if index == 4 && byte & 0xF0 != 0 {
                return Err("wasm LEB128 u32 overflow".into());
            }
            result |= ((byte & 0x7F) as u32) << (7 * index);
            if byte & 0x80 == 0 {
                return Ok(result);
            }
        }
        Err("wasm LEB128 u32 is too long".into())
    }

    pub(super) fn sleb(&mut self, bits: u32) -> Result<i64, String> {
        let max_bytes = bits.div_ceil(7);
        let mut result = 0u64;
        let mut shift = 0u32;
        for _ in 0..max_bytes {
            let byte = self.u8()?;
            result |= ((byte & 0x7F) as u64).wrapping_shl(shift);
            shift += 7;
            if byte & 0x80 == 0 {
                if shift < 64 && byte & 0x40 != 0 {
                    result |= !0u64 << shift;
                }
                return Ok(result as i64);
            }
        }
        Err("wasm LEB128 signed value is too long".into())
    }

    pub(super) fn s32(&mut self) -> Result<i64, String> {
        self.sleb(32)
    }

    pub(super) fn s33(&mut self) -> Result<i64, String> {
        self.sleb(33)
    }

    pub(super) fn s64(&mut self) -> Result<i64, String> {
        self.sleb(64)
    }

    pub(super) fn vec_len(&mut self) -> Result<usize, String> {
        let count = self.u32()?;
        if count > MAX_VEC_ITEMS || count as usize > self.remaining() {
            return Err("wasm vector immediate is too large".into());
        }
        Ok(count as usize)
    }
}
