//! Lenient deserialization helpers shared by the wire models.

use serde::{Deserialize, Deserializer, de};

/// A JSON scalar that may arrive as a number, a numeric string, a bool, or null.
#[derive(Deserialize)]
#[serde(untagged)]
enum Scalar {
    U(u64),
    I(i64),
    F(f64),
    S(String),
    B(bool),
}

/// Deserialize a `u64` from a number or numeric string; null/empty become 0.
pub fn lenient_u64<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
    Ok(lenient_opt_u64(d)?.unwrap_or_default())
}

/// Deserialize an optional `u64` from a number or numeric string.
pub fn lenient_opt_u64<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
    match Option::<Scalar>::deserialize(d)? {
        None => Ok(None),
        Some(Scalar::U(v)) => Ok(Some(v)),
        Some(Scalar::I(v)) => u64::try_from(v)
            .map(Some)
            .map_err(|_| de::Error::custom(format!("negative size {v}"))),
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)] // sizes are integral
        Some(Scalar::F(v)) if v >= 0.0 => Ok(Some(v as u64)),
        Some(Scalar::F(v)) => Err(de::Error::custom(format!("invalid size {v}"))),
        Some(Scalar::S(s)) if s.trim().is_empty() => Ok(None),
        Some(Scalar::S(s)) => s
            .trim()
            .parse()
            .map(Some)
            .map_err(|_| de::Error::custom(format!("invalid integer {s:?}"))),
        Some(Scalar::B(b)) => Err(de::Error::custom(format!("expected integer, got {b}"))),
    }
}

/// Deserialize an `i64` from a number or numeric string; null/empty become 0.
pub fn lenient_i64<'de, D: Deserializer<'de>>(d: D) -> Result<i64, D::Error> {
    match Option::<Scalar>::deserialize(d)? {
        None => Ok(0),
        Some(Scalar::U(v)) => i64::try_from(v).map_err(de::Error::custom),
        Some(Scalar::I(v)) => Ok(v),
        #[allow(clippy::cast_possible_truncation)] // integral server values
        Some(Scalar::F(v)) => Ok(v as i64),
        Some(Scalar::S(s)) if s.trim().is_empty() => Ok(0),
        Some(Scalar::S(s)) => s
            .trim()
            .parse()
            .map_err(|_| de::Error::custom(format!("invalid integer {s:?}"))),
        Some(Scalar::B(b)) => Err(de::Error::custom(format!("expected integer, got {b}"))),
    }
}

/// Deserialize a `bool` from a bool, `"true"`/`"false"`, or 0/1; null becomes false.
pub fn lenient_bool<'de, D: Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
    Ok(match Option::<Scalar>::deserialize(d)? {
        None => false,
        Some(Scalar::B(b)) => b,
        Some(Scalar::U(v)) => v != 0,
        Some(Scalar::I(v)) => v != 0,
        Some(Scalar::F(v)) => v != 0.0,
        Some(Scalar::S(s)) => {
            matches!(s.trim().to_ascii_lowercase().as_str(), "true" | "1" | "yes")
        }
    })
}

/// Deserialize a `Vec<T>` where null is treated as empty.
pub fn null_as_empty<'de, D, T>(d: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Ok(Option::<Vec<T>>::deserialize(d)?.unwrap_or_default())
}

/// Deserialize a `String` where null is treated as empty.
pub fn null_as_empty_string<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    Ok(match Option::<Scalar>::deserialize(d)? {
        None => String::new(),
        Some(Scalar::S(s)) => s,
        Some(Scalar::U(v)) => v.to_string(),
        Some(Scalar::I(v)) => v.to_string(),
        Some(Scalar::F(v)) => v.to_string(),
        Some(Scalar::B(v)) => v.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;

    #[derive(Deserialize)]
    struct Probe {
        #[serde(default, deserialize_with = "super::lenient_u64")]
        size: u64,
        #[serde(default, deserialize_with = "super::lenient_bool")]
        flag: bool,
    }

    #[test]
    fn lenient_numbers_and_bools() {
        let p: Probe = serde_json::from_str(r#"{"size":"1024","flag":"true"}"#).unwrap();
        assert_eq!(p.size, 1024);
        assert!(p.flag);
        let p: Probe = serde_json::from_str(r#"{"size":2048,"flag":1}"#).unwrap();
        assert_eq!(p.size, 2048);
        assert!(p.flag);
        let p: Probe = serde_json::from_str(r#"{"size":null,"flag":null}"#).unwrap();
        assert_eq!(p.size, 0);
        assert!(!p.flag);
        let p: Probe = serde_json::from_str("{}").unwrap();
        assert_eq!(p.size, 0);
    }
}
