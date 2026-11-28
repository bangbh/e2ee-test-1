use std::convert::TryInto;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolEncodingError {
    LengthOverflow,
    Truncated { needed: usize, remaining: usize },
    InvalidUtf8,
    TrailingBytes { remaining: usize },
    InvalidFixedLength { expected: usize, actual: usize },
}

pub type ProtocolEncodingResult<T> = Result<T, ProtocolEncodingError>;

pub fn append_u8(out: &mut Vec<u8>, value: u8) {
    out.push(value);
}

pub fn append_u16_le(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

pub fn append_u32_le(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

pub fn append_u64_le(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

pub fn append_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> ProtocolEncodingResult<()> {
    let len: u32 = bytes
        .len()
        .try_into()
        .map_err(|_| ProtocolEncodingError::LengthOverflow)?;

    append_u32_le(out, len);
    out.extend_from_slice(bytes);

    Ok(())
}

pub fn append_string(out: &mut Vec<u8>, value: &str) -> ProtocolEncodingResult<()> {
    append_bytes(out, value.as_bytes())
}

pub fn append_fixed<const N: usize>(out: &mut Vec<u8>, bytes: &[u8]) -> ProtocolEncodingResult<()> {
    if bytes.len() != N {
        return Err(ProtocolEncodingError::InvalidFixedLength {
            expected: N,
            actual: bytes.len(),
        });
    }

    out.extend_from_slice(bytes);

    Ok(())
}

#[derive(Debug, Clone)]
pub struct Decoder<'a> {
    input: &'a [u8],
    offset: usize,
}

impl<'a> Decoder<'a> {
    pub fn new(input: &'a [u8]) -> Self {
        Self { input, offset: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.input.len().saturating_sub(self.offset)
    }

    pub fn offset(&self) -> usize {
        self.offset
    }

    pub fn remaining_bytes(&self) -> &'a [u8] {
        &self.input[self.offset..]
    }

    pub fn read_u8(&mut self) -> ProtocolEncodingResult<u8> {
        if self.remaining() < 1 {
            return Err(ProtocolEncodingError::Truncated {
                needed: 1,
                remaining: self.remaining(),
            });
        }

        let value = self.input[self.offset];
        self.offset += 1;

        Ok(value)
    }

    pub fn read_u16_le(&mut self) -> ProtocolEncodingResult<u16> {
        let bytes = self.read_fixed::<2>()?;

        Ok(u16::from_le_bytes(bytes))
    }

    pub fn read_u32_le(&mut self) -> ProtocolEncodingResult<u32> {
        let bytes = self.read_fixed::<4>()?;

        Ok(u32::from_le_bytes(bytes))
    }

    pub fn read_u64_le(&mut self) -> ProtocolEncodingResult<u64> {
        let bytes = self.read_fixed::<8>()?;

        Ok(u64::from_le_bytes(bytes))
    }

    pub fn read_fixed<const N: usize>(&mut self) -> ProtocolEncodingResult<[u8; N]> {
        if self.remaining() < N {
            return Err(ProtocolEncodingError::Truncated {
                needed: N,
                remaining: self.remaining(),
            });
        }

        let start = self.offset;
        let end = self.offset + N;

        self.offset = end;

        Ok(self.input[start..end]
            .try_into()
            .expect("slice length checked"))
    }

    pub fn read_bytes(&mut self) -> ProtocolEncodingResult<Vec<u8>> {
        let len = self.read_u32_le()? as usize;

        if self.remaining() < len {
            return Err(ProtocolEncodingError::Truncated {
                needed: len,
                remaining: self.remaining(),
            });
        }

        let start = self.offset;
        let end = self.offset + len;

        self.offset = end;

        Ok(self.input[start..end].to_vec())
    }

    pub fn read_string(&mut self) -> ProtocolEncodingResult<String> {
        let bytes = self.read_bytes()?;

        String::from_utf8(bytes).map_err(|_| ProtocolEncodingError::InvalidUtf8)
    }

    pub fn ensure_finished(&self) -> ProtocolEncodingResult<()> {
        let remaining = self.remaining();

        if remaining != 0 {
            return Err(ProtocolEncodingError::TrailingBytes { remaining });
        }

        Ok(())
    }
}

pub fn encode_info(fields: &[&[u8]]) -> ProtocolEncodingResult<Vec<u8>> {
    let mut out = Vec::new();

    for field in fields {
        append_bytes(&mut out, field)?;
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{:02x}", b)).collect()
    }

    #[test]
    fn append_and_read_u16_le() {
        let mut out = Vec::new();

        append_u16_le(&mut out, 0x1234);

        assert_eq!(hex(&out), "3412");

        let mut decoder = Decoder::new(&out);

        assert_eq!(decoder.read_u16_le().unwrap(), 0x1234);
        decoder.ensure_finished().unwrap();
    }

    #[test]
    fn append_and_read_bytes_use_current_u32le_length_prefix() {
        let mut out = Vec::new();

        append_bytes(&mut out, b"abc").unwrap();

        assert_eq!(hex(&out), "03000000616263");

        let mut decoder = Decoder::new(&out);

        assert_eq!(decoder.read_bytes().unwrap(), b"abc");
        decoder.ensure_finished().unwrap();
    }

    #[test]
    fn append_and_read_string_use_utf8_lp_bytes() {
        let mut out = Vec::new();

        append_string(&mut out, "hello").unwrap();

        assert_eq!(hex(&out), "0500000068656c6c6f");

        let mut decoder = Decoder::new(&out);

        assert_eq!(decoder.read_string().unwrap(), "hello");
        decoder.ensure_finished().unwrap();
    }

    #[test]
    fn remaining_bytes_returns_unread_suffix() {
        let input = [1u8, 2u8, 3u8, 4u8];

        let mut decoder = Decoder::new(&input);

        assert_eq!(decoder.remaining_bytes(), &[1, 2, 3, 4]);

        assert_eq!(decoder.read_u8().unwrap(), 1);
        assert_eq!(decoder.remaining_bytes(), &[2, 3, 4]);

        let fixed = decoder.read_fixed::<2>().unwrap();

        assert_eq!(fixed, [2, 3]);
        assert_eq!(decoder.remaining_bytes(), &[4]);
    }

    #[test]
    fn reject_trailing_bytes() {
        let input = [1u8, 2u8];

        let mut decoder = Decoder::new(&input);

        assert_eq!(decoder.read_u8().unwrap(), 1);

        assert_eq!(
            decoder.ensure_finished(),
            Err(ProtocolEncodingError::TrailingBytes { remaining: 1 })
        );
    }

    #[test]
    fn encode_info_is_lp_concat() {
        let info = encode_info(&[b"alpha", b"", &[0, 1, 2]]).unwrap();

        assert_eq!(hex(&info), "05000000616c7068610000000003000000000102");
    }
}
