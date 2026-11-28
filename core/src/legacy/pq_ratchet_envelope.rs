use anyhow::{bail, Result};

const PQ_RATCHET_ENVELOPE_VERSION: u8 = 1;

/// Production algorithm id for the PQ ratchet envelope.
///
/// Important: ML-KEM-768 intentionally gets a new id instead of reusing a
/// legacy pre-standard id. Production parsing must fail closed on unknown or
/// legacy ids; legacy migration, if needed, should live in a separate module
/// behind a dedicated migration feature.
const PQ_RATCHET_ALGORITHM_MLKEM768_ID: u8 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqRatchetAlgorithm {
    MlKem768 = PQ_RATCHET_ALGORITHM_MLKEM768_ID as isize,
}

impl PqRatchetAlgorithm {
    fn from_u8(value: u8) -> Result<Self> {
        match value {
            PQ_RATCHET_ALGORITHM_MLKEM768_ID => Ok(Self::MlKem768),
            _ => bail!("Unsupported PQ ratchet algorithm id: {}", value),
        }
    }

    fn as_u8(self) -> u8 {
        self as u8
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqRatchetEnvelope {
    pub version: u8,
    pub pq_algorithm: PqRatchetAlgorithm,
    pub message_number: u64,
    pub pq_ciphertext: Vec<u8>,
    pub sender_next_pq_public_key: Vec<u8>,
    pub aead_ciphertext: Vec<u8>,
}

impl PqRatchetEnvelope {
    /// Create a production PQ ratchet envelope using ML-KEM-768.
    pub fn new_mlkem768(
        message_number: u64,
        pq_ciphertext: Vec<u8>,
        sender_next_pq_public_key: Vec<u8>,
        aead_ciphertext: Vec<u8>,
    ) -> Self {
        Self {
            version: PQ_RATCHET_ENVELOPE_VERSION,
            pq_algorithm: PqRatchetAlgorithm::MlKem768,
            message_number,
            pq_ciphertext,
            sender_next_pq_public_key,
            aead_ciphertext,
        }
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        if self.version != PQ_RATCHET_ENVELOPE_VERSION {
            bail!("Unsupported PQ ratchet envelope version: {}", self.version);
        }

        if self.pq_algorithm != PqRatchetAlgorithm::MlKem768 {
            bail!("Unsupported PQ ratchet algorithm");
        }

        let mut output = Vec::new();

        output.push(self.version);
        output.push(self.pq_algorithm.as_u8());
        output.extend_from_slice(&self.message_number.to_le_bytes());

        append_bytes(&mut output, &self.pq_ciphertext)?;
        append_bytes(&mut output, &self.sender_next_pq_public_key)?;
        append_bytes(&mut output, &self.aead_ciphertext)?;

        Ok(output)
    }

    pub fn from_bytes(input: &[u8]) -> Result<Self> {
        if input.len() < 1 + 1 + 8 {
            bail!("PQ ratchet envelope too short");
        }

        let version = input[0];

        if version != PQ_RATCHET_ENVELOPE_VERSION {
            bail!("Unsupported PQ ratchet envelope version: {}", version);
        }

        let pq_algorithm = PqRatchetAlgorithm::from_u8(input[1])?;

        let mut offset = 2;

        let message_number = read_u64_le(input, &mut offset)?;
        let pq_ciphertext = read_bytes(input, &mut offset)?;
        let sender_next_pq_public_key = read_bytes(input, &mut offset)?;
        let aead_ciphertext = read_bytes(input, &mut offset)?;

        if offset != input.len() {
            bail!("PQ ratchet envelope has trailing bytes");
        }

        Ok(Self {
            version,
            pq_algorithm,
            message_number,
            pq_ciphertext,
            sender_next_pq_public_key,
            aead_ciphertext,
        })
    }
}

fn append_bytes(output: &mut Vec<u8>, value: &[u8]) -> Result<()> {
    if value.len() > u32::MAX as usize {
        bail!("Value too large to encode");
    }

    output.extend_from_slice(&(value.len() as u32).to_le_bytes());
    output.extend_from_slice(value);

    Ok(())
}

fn read_u32_le(input: &[u8], offset: &mut usize) -> Result<u32> {
    if input.len() < *offset + 4 {
        bail!("Not enough bytes to read u32");
    }

    let bytes: [u8; 4] = input[*offset..*offset + 4]
        .try_into()
        .expect("slice length checked");

    *offset += 4;

    Ok(u32::from_le_bytes(bytes))
}

fn read_u64_le(input: &[u8], offset: &mut usize) -> Result<u64> {
    if input.len() < *offset + 8 {
        bail!("Not enough bytes to read u64");
    }

    let bytes: [u8; 8] = input[*offset..*offset + 8]
        .try_into()
        .expect("slice length checked");

    *offset += 8;

    Ok(u64::from_le_bytes(bytes))
}

fn read_bytes(input: &[u8], offset: &mut usize) -> Result<Vec<u8>> {
    let len = read_u32_le(input, offset)? as usize;

    if input.len() < *offset + len {
        bail!("Length-prefixed field is truncated");
    }

    let value = input[*offset..*offset + len].to_vec();

    *offset += len;

    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pq_ratchet_envelope_mlkem768_roundtrip_passes() {
        let envelope = PqRatchetEnvelope::new_mlkem768(
            7,
            vec![1, 2, 3],
            vec![4, 5, 6, 7],
            vec![8, 9, 10, 11, 12],
        );

        let encoded = envelope.to_bytes().unwrap();
        let decoded = PqRatchetEnvelope::from_bytes(&encoded).unwrap();

        assert_eq!(decoded.version, 1);
        assert_eq!(decoded.pq_algorithm, PqRatchetAlgorithm::MlKem768);
        assert_eq!(decoded.message_number, 7);
        assert_eq!(decoded.pq_ciphertext, vec![1, 2, 3]);
        assert_eq!(decoded.sender_next_pq_public_key, vec![4, 5, 6, 7]);
        assert_eq!(decoded.aead_ciphertext, vec![8, 9, 10, 11, 12]);
    }

    #[test]
    fn pq_ratchet_envelope_rejects_bad_version() {
        let mut envelope = PqRatchetEnvelope::new_mlkem768(
            0,
            vec![1],
            vec![2],
            vec![3],
        )
        .to_bytes()
        .unwrap();

        envelope[0] = 99;

        assert!(PqRatchetEnvelope::from_bytes(&envelope).is_err());
    }

    #[test]
    fn pq_ratchet_envelope_rejects_unsupported_algorithm_id() {
        let mut envelope = PqRatchetEnvelope::new_mlkem768(
            0,
            vec![1],
            vec![2],
            vec![3],
        )
        .to_bytes()
        .unwrap();

        envelope[1] = 1;

        assert!(PqRatchetEnvelope::from_bytes(&envelope).is_err());
    }

    #[test]
    fn pq_ratchet_envelope_rejects_trailing_bytes() {
        let mut envelope = PqRatchetEnvelope::new_mlkem768(
            0,
            vec![1],
            vec![2],
            vec![3],
        )
        .to_bytes()
        .unwrap();

        envelope.push(0xff);

        assert!(PqRatchetEnvelope::from_bytes(&envelope).is_err());
    }

    #[test]
    fn pq_ratchet_envelope_rejects_truncated_field() {
        let mut envelope = PqRatchetEnvelope::new_mlkem768(
            0,
            vec![1, 2, 3],
            vec![4, 5, 6],
            vec![7, 8, 9],
        )
        .to_bytes()
        .unwrap();

        envelope.pop();

        assert!(PqRatchetEnvelope::from_bytes(&envelope).is_err());
    }
}