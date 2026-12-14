//! Exact fixed-point decimal arithmetic backed by signed 128-bit nanos (`value = raw * 10^-9`).
//!
//! Eliminates IEEE-754 binary floating-point drift in pre-trade risk limits, option collateral
//! calculations, share encumbrance checks, and order pricing.

use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::str::FromStr;
use thiserror::Error;

/// Scaling factor (`10^9` nanos per whole unit).
pub const NANOS_PER_UNIT: i128 = 1_000_000_000;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DecimalError {
    #[error("decimal overflow")]
    Overflow,
    #[error("division by zero")]
    DivisionByZero,
    #[error("non-finite floating point value")]
    NonFiniteFloat,
    #[error("invalid decimal format: {0}")]
    InvalidFormat(String),
}

/// Exact fixed-point decimal with 9 decimal places (`10^-9`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct FixedDecimal(i128);

impl FixedDecimal {
    pub const ZERO: Self = Self(0);
    pub const ONE: Self = Self(NANOS_PER_UNIT);
    pub const HUNDRED: Self = Self(100 * NANOS_PER_UNIT);
    pub const MAX: Self = Self(i128::MAX);
    pub const MIN: Self = Self(i128::MIN);

    #[inline]
    pub const fn from_scaled_nanos(nanos: i128) -> Self {
        Self(nanos)
    }

    #[inline]
    pub const fn scaled_nanos(self) -> i128 {
        self.0
    }

    pub fn from_i64(units: i64) -> Result<Self, DecimalError> {
        (units as i128)
            .checked_mul(NANOS_PER_UNIT)
            .map(Self)
            .ok_or(DecimalError::Overflow)
    }

    /// Parse an exact decimal string with up to 9 fractional digits.
    pub fn from_str_exact(s: &str) -> Result<Self, DecimalError> {
        parse_decimal_str(s, false)
    }

    /// Parse a decimal string (including scientific notation like `1.5e-4`), rounding
    /// half away from zero if more than 9 fractional digits exist.
    pub fn from_str_rounded(s: &str) -> Result<Self, DecimalError> {
        parse_decimal_str(s, true)
    }

    pub fn from_f64_checked(v: f64) -> Result<Self, DecimalError> {
        if !v.is_finite() {
            return Err(DecimalError::NonFiniteFloat);
        }
        if v == 0.0 {
            return Ok(Self::ZERO);
        }
        // Format deterministically and parse so decimal representation is exact.
        let s = format!("{v:.9}");
        parse_decimal_str(&s, true)
    }

    pub fn to_f64(self) -> f64 {
        let units = (self.0 / NANOS_PER_UNIT) as f64;
        let nanos = (self.0 % NANOS_PER_UNIT) as f64;
        units + nanos * 1e-9
    }

    #[inline]
    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }

    #[inline]
    pub const fn is_positive(self) -> bool {
        self.0 > 0
    }

    #[inline]
    pub const fn is_negative(self) -> bool {
        self.0 < 0
    }

    #[inline]
    pub const fn is_whole_integer(self) -> bool {
        self.0 % NANOS_PER_UNIT == 0
    }

    pub fn abs(self) -> Result<Self, DecimalError> {
        self.0.checked_abs().map(Self).ok_or(DecimalError::Overflow)
    }

    pub fn checked_neg(self) -> Result<Self, DecimalError> {
        self.0.checked_neg().map(Self).ok_or(DecimalError::Overflow)
    }

    pub fn checked_add(self, rhs: Self) -> Result<Self, DecimalError> {
        self.0
            .checked_add(rhs.0)
            .map(Self)
            .ok_or(DecimalError::Overflow)
    }

    #[inline]
    pub const fn saturating_add(self, rhs: Self) -> Self {
        Self(self.0.saturating_add(rhs.0))
    }

    pub fn checked_sub(self, rhs: Self) -> Result<Self, DecimalError> {
        self.0
            .checked_sub(rhs.0)
            .map(Self)
            .ok_or(DecimalError::Overflow)
    }

    /// Overflow-safe fixed-point multiplication with half-away-from-zero rounding.
    pub fn checked_mul(self, rhs: Self) -> Result<Self, DecimalError> {
        let a_hi = self.0 / NANOS_PER_UNIT;
        let a_lo = self.0 % NANOS_PER_UNIT;
        let b_hi = rhs.0 / NANOS_PER_UNIT;
        let b_lo = rhs.0 % NANOS_PER_UNIT;

        let term1 = a_hi
            .checked_mul(b_hi)
            .and_then(|v| v.checked_mul(NANOS_PER_UNIT))
            .ok_or(DecimalError::Overflow)?;
        let term2 = a_hi.checked_mul(b_lo).ok_or(DecimalError::Overflow)?;
        let term3 = a_lo.checked_mul(b_hi).ok_or(DecimalError::Overflow)?;

        let prod_lo = a_lo * b_lo;
        let mut term4 = prod_lo / NANOS_PER_UNIT;
        let rem_lo = prod_lo % NANOS_PER_UNIT;
        if rem_lo.abs() * 2 >= NANOS_PER_UNIT {
            term4 += prod_lo.signum();
        }

        term1
            .checked_add(term2)
            .and_then(|v| v.checked_add(term3))
            .and_then(|v| v.checked_add(term4))
            .map(Self)
            .ok_or(DecimalError::Overflow)
    }

    /// Overflow-safe fixed-point division with half-away-from-zero rounding.
    pub fn checked_div(self, rhs: Self) -> Result<Self, DecimalError> {
        if rhs.0 == 0 {
            return Err(DecimalError::DivisionByZero);
        }
        let q = self.0.checked_div(rhs.0).ok_or(DecimalError::Overflow)?;
        let r = self.0.checked_rem(rhs.0).ok_or(DecimalError::Overflow)?;

        let hi = q
            .checked_mul(NANOS_PER_UNIT)
            .ok_or(DecimalError::Overflow)?;
        let num = r
            .checked_mul(NANOS_PER_UNIT)
            .ok_or(DecimalError::Overflow)?;

        let mut lo = num.checked_div(rhs.0).ok_or(DecimalError::Overflow)?;
        let rem = num.checked_rem(rhs.0).ok_or(DecimalError::Overflow)?;
        let rem_abs = rem.unsigned_abs();
        let rhs_abs = rhs.0.unsigned_abs();
        if rem_abs > 0 && rem_abs >= rhs_abs - rem_abs {
            let sign = if (num < 0) ^ (rhs.0 < 0) { -1 } else { 1 };
            lo = lo.checked_add(sign).ok_or(DecimalError::Overflow)?;
        }

        hi.checked_add(lo).map(Self).ok_or(DecimalError::Overflow)
    }

    pub fn min_val(self, other: Self) -> Self {
        if self.0 <= other.0 {
            self
        } else {
            other
        }
    }

    pub fn max_val(self, other: Self) -> Self {
        if self.0 >= other.0 {
            self
        } else {
            other
        }
    }
}

fn parse_decimal_str(raw: &str, allow_rounding: bool) -> Result<FixedDecimal, DecimalError> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(DecimalError::InvalidFormat("empty string".to_string()));
    }

    let (neg, rest) = if let Some(r) = s.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = s.strip_prefix('+') {
        (false, r)
    } else {
        (false, s)
    };

    if rest.is_empty() {
        return Err(DecimalError::InvalidFormat(s.to_string()));
    }

    // Split optional scientific exponent (`e` or `E`).
    let (mantissa, exp): (&str, i32) = match rest.find(['e', 'E']) {
        Some(idx) => {
            let m = &rest[..idx];
            let e_str = &rest[idx + 1..];
            if e_str.is_empty() {
                return Err(DecimalError::InvalidFormat(s.to_string()));
            }
            let e_val: i32 = e_str
                .parse()
                .map_err(|_| DecimalError::InvalidFormat(s.to_string()))?;
            (m, e_val)
        }
        None => (rest, 0),
    };

    let (int_str, frac_str) = match mantissa.split_once('.') {
        Some((i, f)) => {
            if f.contains('.') {
                return Err(DecimalError::InvalidFormat(s.to_string()));
            }
            (i, f)
        }
        None => (mantissa, ""),
    };

    if (int_str.is_empty() && frac_str.is_empty())
        || !int_str.bytes().all(|b| b.is_ascii_digit())
        || !frac_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(DecimalError::InvalidFormat(s.to_string()));
    }

    // Build combined digit stream representing value = digits * 10^(exp - frac_str.len()).
    let mut digits = String::with_capacity(int_str.len() + frac_str.len());
    digits.push_str(int_str);
    digits.push_str(frac_str);
    let trimmed = digits.trim_start_matches('0');
    if trimmed.is_empty() {
        return Ok(FixedDecimal::ZERO);
    }

    // Target scale is 10^-9, so we want `trimmed * 10^(shift)` where:
    // shift = exp - frac_str.len() + 9
    let frac_len = i32::try_from(frac_str.len()).map_err(|_| DecimalError::Overflow)?;
    let shift = exp
        .checked_sub(frac_len)
        .and_then(|v| v.checked_add(9))
        .ok_or(DecimalError::Overflow)?;

    let abs_nanos: i128 = if shift >= 0 {
        let mut acc: i128 = 0;
        for b in trimmed.bytes() {
            acc = acc
                .checked_mul(10)
                .and_then(|v| v.checked_add((b - b'0') as i128))
                .ok_or(DecimalError::Overflow)?;
        }
        for _ in 0..shift {
            acc = acc.checked_mul(10).ok_or(DecimalError::Overflow)?;
        }
        acc
    } else {
        let drop_digits = (-shift) as usize;
        if drop_digits >= trimmed.len() {
            // Check whether all dropped digits are zero or if half-away-from-zero rounds to 1.
            let any_nonzero = trimmed.bytes().any(|b| b != b'0');
            if !allow_rounding && any_nonzero {
                return Err(DecimalError::InvalidFormat(format!(
                    "precision exceeds 9 fractional digits: {s}"
                )));
            }
            if drop_digits == trimmed.len() && trimmed.as_bytes()[0] >= b'5' {
                1
            } else {
                0
            }
        } else {
            let keep_len = trimmed.len() - drop_digits;
            let keep_part = &trimmed[..keep_len];
            let drop_part = &trimmed[keep_len..];
            if !allow_rounding && drop_part.bytes().any(|b| b != b'0') {
                return Err(DecimalError::InvalidFormat(format!(
                    "precision exceeds 9 fractional digits: {s}"
                )));
            }
            let mut acc: i128 = 0;
            for b in keep_part.bytes() {
                acc = acc
                    .checked_mul(10)
                    .and_then(|v| v.checked_add((b - b'0') as i128))
                    .ok_or(DecimalError::Overflow)?;
            }
            if drop_part.as_bytes()[0] >= b'5' {
                acc = acc.checked_add(1).ok_or(DecimalError::Overflow)?;
            }
            acc
        }
    };

    if neg {
        abs_nanos
            .checked_neg()
            .map(FixedDecimal)
            .ok_or(DecimalError::Overflow)
    } else {
        Ok(FixedDecimal(abs_nanos))
    }
}

impl FromStr for FixedDecimal {
    type Err = DecimalError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_str_rounded(s)
    }
}

impl fmt::Display for FixedDecimal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0 == 0 {
            return f.write_str("0");
        }
        let neg = self.0 < 0;
        let abs = self.0.unsigned_abs();
        let units = abs / (NANOS_PER_UNIT as u128);
        let frac = abs % (NANOS_PER_UNIT as u128);
        if neg {
            f.write_str("-")?;
        }
        if frac == 0 {
            write!(f, "{units}")
        } else {
            let frac_padded = format!("{frac:09}");
            let trimmed = frac_padded.trim_end_matches('0');
            write!(f, "{units}.{trimmed}")
        }
    }
}

impl Serialize for FixedDecimal {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for FixedDecimal {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct FixedDecimalVisitor;

        impl<'de> Visitor<'de> for FixedDecimalVisitor {
            type Value = FixedDecimal;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a decimal string or number")
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                FixedDecimal::from_str_rounded(v).map_err(E::custom)
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                FixedDecimal::from_i64(v).map_err(E::custom)
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                let i = i64::try_from(v).map_err(|_| E::custom("integer overflow"))?;
                FixedDecimal::from_i64(i).map_err(E::custom)
            }

            fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                FixedDecimal::from_f64_checked(v).map_err(E::custom)
            }
        }

        deserializer.deserialize_any(FixedDecimalVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_arithmetic_has_no_float_drift() {
        let a = FixedDecimal::from_str_exact("0.1").unwrap();
        let b = FixedDecimal::from_str_exact("0.2").unwrap();
        let c = FixedDecimal::from_str_exact("0.3").unwrap();
        assert_eq!(a.checked_add(b).unwrap(), c);
        assert_eq!(c.to_string(), "0.3");

        let price = FixedDecimal::from_str_exact("451.25").unwrap();
        let qty = FixedDecimal::from_str_exact("100").unwrap();
        let notional = price.checked_mul(qty).unwrap();
        assert_eq!(notional.to_string(), "45125");

        let ratio = notional
            .checked_div(FixedDecimal::from_str_exact("200000").unwrap())
            .unwrap();
        assert_eq!(ratio.to_string(), "0.225625");
    }

    #[test]
    fn scientific_notation_and_rounding() {
        let small = FixedDecimal::from_str_rounded("1.5e-4").unwrap();
        assert_eq!(small.to_string(), "0.00015");

        let big = FixedDecimal::from_str_rounded("2.5E3").unwrap();
        assert_eq!(big.to_string(), "2500");

        let rounded = FixedDecimal::from_str_rounded("1.0000000005").unwrap();
        assert_eq!(rounded.to_string(), "1.000000001");

        assert!(FixedDecimal::from_str_exact("1.0000000005").is_err());
        assert!(FixedDecimal::from_str_rounded("not-a-number").is_err());
        assert!(FixedDecimal::ONE.checked_div(FixedDecimal::ZERO).is_err());
    }

    #[test]
    fn serde_roundtrip_string_and_number() {
        let d: FixedDecimal = serde_json::from_str("\"452.125\"").unwrap();
        assert_eq!(d.to_string(), "452.125");
        assert_eq!(serde_json::to_string(&d).unwrap(), "\"452.125\"");

        let d_num: FixedDecimal = serde_json::from_str("42.5").unwrap();
        assert_eq!(d_num.to_string(), "42.5");
    }
}
