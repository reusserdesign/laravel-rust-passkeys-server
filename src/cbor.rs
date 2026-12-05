//! The little of CBOR (RFC 8949) that WebAuthn needs: attestation objects and COSE keys.

/// A decoded CBOR value.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Cbor {
    Integer(i128),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Self>),
    Map(Vec<(Self, Self)>),
    Bool(bool),
    Null,
    Float(f64),
}

impl Cbor {
    /// The value of `key` in a map.
    pub(crate) fn get(&self, key: &Self) -> Option<&Self> {
        match self {
            Self::Map(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, value)| value),
            _ => None,
        }
    }

    pub(crate) fn text_key(&self, key: &str) -> Option<&Self> {
        self.get(&Self::Text(key.to_owned()))
    }

    pub(crate) fn int_key(&self, key: i128) -> Option<&Self> {
        self.get(&Self::Integer(key))
    }

    pub(crate) fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(bytes) => Some(bytes),
            _ => None,
        }
    }

    pub(crate) fn as_text(&self) -> Option<&str> {
        match self {
            Self::Text(text) => Some(text),
            _ => None,
        }
    }

    pub(crate) const fn as_integer(&self) -> Option<i128> {
        match self {
            Self::Integer(value) => Some(*value),
            _ => None,
        }
    }
}

/// The CBOR couldn't be decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Malformed;

const MAX_DEPTH: usize = 16;

/// Decodes the first value in `bytes`, and returns it with the number of bytes it took.
pub(crate) fn decode(bytes: &[u8]) -> Result<(Cbor, usize), Malformed> {
    let mut reader = Reader { bytes, at: 0 };
    let value = reader.value(0)?;

    Ok((value, reader.at))
}

/// Decodes `bytes`, which must hold exactly one value.
pub(crate) fn decode_all(bytes: &[u8]) -> Result<Cbor, Malformed> {
    let (value, used) = decode(bytes)?;
    if used != bytes.len() {
        return Err(Malformed);
    }

    Ok(value)
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn take(&mut self, count: usize) -> Result<&[u8], Malformed> {
        let end = self.at.checked_add(count).ok_or(Malformed)?;
        let taken = self.bytes.get(self.at..end).ok_or(Malformed)?;
        self.at = end;
        Ok(taken)
    }

    fn argument(&mut self, info: u8) -> Result<u64, Malformed> {
        Ok(match info {
            0..=23 => u64::from(info),
            24 => u64::from(self.take(1)?[0]),
            25 => u64::from(u16::from_be_bytes(self.take(2)?.try_into().map_err(|_| Malformed)?)),
            26 => u64::from(u32::from_be_bytes(self.take(4)?.try_into().map_err(|_| Malformed)?)),
            27 => u64::from_be_bytes(self.take(8)?.try_into().map_err(|_| Malformed)?),
            // Indefinite lengths and reserved values aren't used by WebAuthn...
            _ => return Err(Malformed),
        })
    }

    fn length(&mut self, info: u8) -> Result<usize, Malformed> {
        let length = usize::try_from(self.argument(info)?).map_err(|_| Malformed)?;
        // A length can't be longer than what's left, which also bounds allocations...
        if length > self.bytes.len() - self.at {
            return Err(Malformed);
        }
        Ok(length)
    }

    fn value(&mut self, depth: usize) -> Result<Cbor, Malformed> {
        if depth > MAX_DEPTH {
            return Err(Malformed);
        }
        let initial = self.take(1)?[0];
        let (major, info) = (initial >> 5, initial & 0x1f);

        Ok(match major {
            0 => Cbor::Integer(i128::from(self.argument(info)?)),
            1 => Cbor::Integer(-1 - i128::from(self.argument(info)?)),
            2 => {
                let length = self.length(info)?;
                Cbor::Bytes(self.take(length)?.to_vec())
            }
            3 => {
                let length = self.length(info)?;
                Cbor::Text(String::from_utf8(self.take(length)?.to_vec()).map_err(|_| Malformed)?)
            }
            4 => {
                let length = self.length(info)?;
                (0..length)
                    .map(|_| self.value(depth + 1))
                    .collect::<Result<_, _>>()
                    .map(Cbor::Array)?
            }
            5 => {
                let length = self.length(info)?;
                (0..length)
                    .map(|_| Ok((self.value(depth + 1)?, self.value(depth + 1)?)))
                    .collect::<Result<_, _>>()
                    .map(Cbor::Map)?
            }
            // A tag: keep the value it tags...
            6 => {
                self.argument(info)?;
                self.value(depth + 1)?
            }
            _ => match info {
                20 => Cbor::Bool(false),
                21 => Cbor::Bool(true),
                22 | 23 => Cbor::Null,
                25 => Cbor::Float(f64::from(half(u16::from_be_bytes(
                    self.take(2)?.try_into().map_err(|_| Malformed)?,
                )))),
                26 => Cbor::Float(f64::from(f32::from_be_bytes(
                    self.take(4)?.try_into().map_err(|_| Malformed)?,
                ))),
                27 => Cbor::Float(f64::from_be_bytes(self.take(8)?.try_into().map_err(|_| Malformed)?)),
                _ => return Err(Malformed),
            },
        })
    }
}

/// A half-precision float as an `f32`.
fn half(bits: u16) -> f32 {
    let sign = if bits & 0x8000 == 0 { 1.0 } else { -1.0 };
    let exponent = i32::from((bits >> 10) & 0x1f);
    let fraction = f32::from(bits & 0x03ff);
    sign * match exponent {
        0 => fraction * 2f32.powi(-24),
        31 if fraction == 0.0 => f32::INFINITY,
        31 => f32::NAN,
        _ => (1.0 + fraction / 1024.0) * 2f32.powi(exponent - 15),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_decode() {
        // {"fmt": "none", "attStmt": {}, "n": -7, "b": h'0102', "a": [true, null]}
        let bytes = [
            0xa5, 0x63, b'f', b'm', b't', 0x64, b'n', b'o', b'n', b'e', 0x67, b'a', b't', b't', b'S', b't', b'm', b't',
            0xa0, 0x61, b'n', 0x26, 0x61, b'b', 0x42, 1, 2, 0x61, b'a', 0x82, 0xf5, 0xf6,
        ];
        let value = decode_all(&bytes).unwrap();

        assert_eq!(value.text_key("fmt").and_then(Cbor::as_text), Some("none"));
        assert_eq!(value.text_key("attStmt"), Some(&Cbor::Map(Vec::new())));
        assert_eq!(value.text_key("n").and_then(Cbor::as_integer), Some(-7));
        assert_eq!(value.text_key("b").and_then(Cbor::as_bytes), Some(&[1u8, 2][..]));
        assert_eq!(
            value.text_key("a"),
            Some(&Cbor::Array(vec![Cbor::Bool(true), Cbor::Null]))
        );
    }

    #[test]
    fn decode_reports_what_it_used() {
        let (value, used) = decode(&[0x18, 100, 0xff, 0xff]).unwrap();

        assert_eq!(value, Cbor::Integer(100));
        assert_eq!(used, 2);
        assert!(decode_all(&[0x18, 100, 0xff]).is_err());
    }

    #[test]
    fn malformed_input_is_refused() {
        assert!(decode(&[]).is_err());
        assert!(
            decode(&[0x5a, 0xff, 0xff, 0xff, 0xff]).is_err(),
            "a length past the end"
        );
        assert!(decode(&[0x5f]).is_err(), "an indefinite length");
        assert!(decode(&[0x81; 64]).is_err(), "too deep");
    }
}
