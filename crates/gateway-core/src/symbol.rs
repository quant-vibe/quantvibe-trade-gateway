//! Canonical US share-class symbol normalization (`BRK.B` <-> `BRK-B`, `BF.B` <-> `BF-B`)
//! and OCC option symbology parsing/formatting.
//!
//! ## Single Source of Truth
//! - Internal canonical equity share-class representation is hyphenated uppercase: `BRK-B`, `BF-B`.
//! - Broker wire APIs that require dotted US share-class symbols (e.g. Alpaca Trading v2, Robinhood)
//!   MUST call [`to_dot_share_class_symbol`] on outbound equity requests and [`canonicalize_symbol`]
//!   on inbound responses, while preserving the broker's exact wire symbol in `broker_symbol`.
//! - International exchange suffixes (`.T`, `.L`, `.V`, `.F`, `.S`, `.HK`, `.TO`, `.SS`, `.SZ`, etc.),
//!   indices (`^VIX`), futures (`ES=F`), crypto pairs (`BTC/USD`, `BTC-USD`), and OCC option contracts
//!   are never corrupted.

use crate::decimal::FixedDecimal;
use crate::error::GatewayError;
use chrono::NaiveDate;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

/// Single-letter international exchange suffixes that MUST NOT be treated as US share classes.
const INTERNATIONAL_SINGLE_LETTER_SUFFIXES: &[&str] = &["T", "L", "V", "F", "S"];

fn occ_option_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^([A-Z0-9.]{1,6})(\d{6})([CP])(\d{8})$").expect("valid OCC regex")
    })
}

/// Returns `true` if `base` and `suffix` look like a US share-class ticker (e.g. `BRK` + `B`, `BF` + `A`).
fn is_us_share_class_parts(base: &str, suffix: &str) -> bool {
    (1..=5).contains(&base.len())
        && base.bytes().all(|b| b.is_ascii_uppercase())
        && suffix.len() == 1
        && suffix.bytes().all(|b| b.is_ascii_uppercase())
        && !INTERNATIONAL_SINGLE_LETTER_SUFFIXES.contains(&suffix)
}

/// Normalize US single-letter share-class dotted tickers (`BRK.B` -> `BRK-B`, `BF.B` -> `BF-B`)
/// while preserving international suffixes (`.T`, `.L`, `.V`, `.F`, `.S`, `.HK`, `.TO`, `.SS`, `.SZ`),
/// crypto pairs (`BTC/USD`, `BTC-USD`), indices (`^VIX`), and futures (`ES=F`).
pub fn canonicalize_us_share_class_symbol(symbol: &str) -> String {
    let clean = symbol.trim().to_ascii_uppercase();
    if let Some((base, suffix)) = clean.split_once('.') {
        if is_us_share_class_parts(base, suffix) {
            return format!("{base}-{suffix}");
        }
    }
    clean
}

/// Convert canonical hyphenated US share-class tickers (`BRK-B` -> `BRK.B`, `BF-B` -> `BF.B`)
/// for broker wire APIs (such as Alpaca and Robinhood) that require dot notation.
///
/// Already-dotted US share-class symbols (`BRK.B`) pass through unchanged.
/// Crypto pairs (`BTC-USD`), international tickers (`7203.T`), and OCC options are untouched.
pub fn to_dot_share_class_symbol(symbol: &str) -> String {
    let clean = symbol.trim().to_ascii_uppercase();
    if is_occ_option_symbol(&clean) {
        return clean;
    }
    if let Some((base, suffix)) = clean.split_once('-') {
        if is_us_share_class_parts(base, suffix) {
            return format!("{base}.{suffix}");
        }
    }
    clean
}

/// Canonicalize any supported symbol (equity share class or OCC option contract).
pub fn canonicalize_symbol(symbol: &str) -> String {
    let clean = symbol.trim().to_ascii_uppercase();
    if is_occ_option_symbol(&clean) {
        return clean;
    }
    canonicalize_us_share_class_symbol(&clean)
}

/// Returns `true` if two symbols represent the exact same canonical instrument
/// (e.g. `BRK.B` == `BRK-B`, `bf.b` == `BF-B`).
pub fn canonical_symbol_eq(a: &str, b: &str) -> bool {
    canonicalize_symbol(a) == canonicalize_symbol(b)
}

/// Parsed structured representation of a 21-char compact OCC option contract symbol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedOccOption {
    /// Canonical underlying equity ticker (e.g. `NVDA`, `BRK-B`).
    pub underlying: String,
    /// Raw OCC root as written on the contract (e.g. `NVDA`, `BRKB`, or `BRK.B`).
    pub raw_root: String,
    /// Expiration date (`YYYY-MM-DD`).
    pub expiration: String,
    /// `"CALL"` or `"PUT"`.
    pub option_type: String,
    /// Positive exact strike price in USD (`FixedDecimal`).
    pub strike: FixedDecimal,
    /// Compact uppercase OCC symbol (e.g. `NVDA261218C00140000`).
    pub occ_symbol: String,
}

/// Return `true` when `symbol` matches compact OCC option symbology.
pub fn is_occ_option_symbol(symbol: &str) -> bool {
    let clean = symbol.trim().to_ascii_uppercase();
    let Some(caps) = occ_option_re().captures(&clean) else {
        return false;
    };
    let yymmdd = &caps[2];
    let strike_raw = &caps[4];
    let (Ok(yy), Ok(mm), Ok(dd), Ok(strike_mills)) = (
        yymmdd[0..2].parse::<i32>(),
        yymmdd[2..4].parse::<u32>(),
        yymmdd[4..6].parse::<u32>(),
        strike_raw.parse::<u64>(),
    ) else {
        return false;
    };
    NaiveDate::from_ymd_opt(2000 + yy, mm, dd).is_some() && strike_mills > 0
}

/// Parse a compact OCC option symbol (e.g. `NVDA261218C00140000` or `BRKB261218C00450000`)
/// into structured fields with exact fixed-point strike.
pub fn parse_occ_option_symbol(occ_symbol: &str) -> Result<ParsedOccOption, GatewayError> {
    let clean = occ_symbol.trim().to_ascii_uppercase();
    let caps = occ_option_re().captures(&clean).ok_or_else(|| {
        GatewayError::Parse(format!("invalid OCC option symbol: {occ_symbol:?}"))
    })?;

    let raw_root = caps.get(1).unwrap().as_str();
    let yymmdd = caps.get(2).unwrap().as_str();
    let cp = caps.get(3).unwrap().as_str();
    let strike_str = caps.get(4).unwrap().as_str();

    let yy: i32 = yymmdd[0..2]
        .parse()
        .map_err(|_| GatewayError::Parse(format!("invalid OCC year in {occ_symbol:?}")))?;
    let mm: u32 = yymmdd[2..4]
        .parse()
        .map_err(|_| GatewayError::Parse(format!("invalid OCC month in {occ_symbol:?}")))?;
    let dd: u32 = yymmdd[4..6]
        .parse()
        .map_err(|_| GatewayError::Parse(format!("invalid OCC day in {occ_symbol:?}")))?;
    let exp_date = NaiveDate::from_ymd_opt(2000 + yy, mm, dd).ok_or_else(|| {
        GatewayError::Parse(format!("invalid OCC calendar date in {occ_symbol:?}"))
    })?;

    let strike_mills: i128 = strike_str
        .parse()
        .map_err(|_| GatewayError::Parse(format!("invalid OCC strike in {occ_symbol:?}")))?;
    if strike_mills <= 0 {
        return Err(GatewayError::Parse(format!(
            "OCC option strike must be positive in {occ_symbol:?}"
        )));
    }
    let strike_nanos = strike_mills
        .checked_mul(1_000_000)
        .ok_or_else(|| GatewayError::Parse("OCC strike overflow".to_string()))?;
    let strike = FixedDecimal::from_scaled_nanos(strike_nanos);

    let option_type = if cp == "C" { "CALL" } else { "PUT" }.to_string();
    let underlying = canonicalize_us_share_class_symbol(raw_root);

    Ok(ParsedOccOption {
        underlying,
        raw_root: raw_root.to_string(),
        expiration: exp_date.format("%Y-%m-%d").to_string(),
        option_type,
        strike,
        occ_symbol: clean,
    })
}

/// Format option contract attributes into a compact OCC option symbol.
///
/// Share-class symbols like `BRK-B` are formatted with dot notation (`BRK.B`) or compact root
/// if `strip_share_class_separator` is `true` (e.g. `BRKB`).
pub fn format_occ_option_symbol(
    underlying: &str,
    expiration_iso: &str,
    option_type: &str,
    strike: FixedDecimal,
    strip_share_class_separator: bool,
) -> Result<String, GatewayError> {
    let canonical = canonicalize_us_share_class_symbol(underlying);
    let root = if strip_share_class_separator {
        canonical.replace(['-', '.'], "")
    } else {
        to_dot_share_class_symbol(&canonical)
    };
    if root.is_empty()
        || root.len() > 6
        || !root
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'.')
    {
        return Err(GatewayError::Validation(format!(
            "unsupported OCC option underlying root: {underlying:?}"
        )));
    }

    let exp_trimmed = expiration_iso.trim();
    let exp_prefix = exp_trimmed.get(0..10).unwrap_or(exp_trimmed);
    let exp_date = NaiveDate::parse_from_str(exp_prefix, "%Y-%m-%d").map_err(|e| {
        GatewayError::Validation(format!("invalid option expiration {expiration_iso:?}: {e}"))
    })?;

    let cp = match option_type.trim().to_ascii_uppercase().as_str() {
        "C" | "CALL" => 'C',
        "P" | "PUT" => 'P',
        other => {
            return Err(GatewayError::Validation(format!(
                "invalid option type {other:?}; expected CALL or PUT"
            )));
        }
    };

    if !strike.is_positive() {
        return Err(GatewayError::Validation(
            "option strike must be positive".to_string(),
        ));
    }
    // Convert nanos (10^-9) to OCC thousandths (10^-3) with half-away-from-zero rounding.
    let nanos = strike.scaled_nanos();
    let strike_mills = (nanos + 500_000) / 1_000_000;
    if strike_mills <= 0 || strike_mills > 99_999_999 {
        return Err(GatewayError::Validation(format!(
            "option strike out of OCC range: {strike}"
        )));
    }

    Ok(format!(
        "{root}{}{cp}{strike_mills:08}",
        exp_date.format("%y%m%d")
    ))
}

/// Extract canonical underlying symbol from an OCC option symbol (returns `None` for non-options).
pub fn extract_option_underlying_canonical(symbol: &str) -> Option<String> {
    parse_occ_option_symbol(symbol).ok().map(|p| p.underlying)
}

/// Returns `true` if an OCC option root/underlying matches an equity symbol, handling both
/// dotted/hyphenated US share classes (`BRK.B` <-> `BRK-B`) AND compact OCC roots where the
/// share-class separator is removed (`BRKB` <-> `BRK-B`, `BFB` <-> `BF-B`).
pub fn option_root_matches_equity(option_root_or_occ: &str, equity_symbol: &str) -> bool {
    let opt_root = match parse_occ_option_symbol(option_root_or_occ) {
        Ok(parsed) => parsed.underlying,
        Err(_) => canonicalize_us_share_class_symbol(option_root_or_occ),
    };
    let eq_canon = canonicalize_us_share_class_symbol(equity_symbol);
    if opt_root == eq_canon {
        return true;
    }
    // Match compact OCC share-class roots such as `BRKB` <-> `BRK-B` and `BFB` <-> `BF-B`.
    if let Some((base, suffix)) = eq_canon.split_once('-') {
        if is_us_share_class_parts(base, suffix) {
            let compact = format!("{base}{suffix}");
            if opt_root == compact {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_us_share_classes_and_preserves_international() {
        assert_eq!(canonicalize_us_share_class_symbol("BRK.B"), "BRK-B");
        assert_eq!(canonicalize_us_share_class_symbol("brk.b"), "BRK-B");
        assert_eq!(canonicalize_us_share_class_symbol("BRK-B"), "BRK-B");
        assert_eq!(canonicalize_us_share_class_symbol("BF.B"), "BF-B");
        assert_eq!(canonicalize_us_share_class_symbol("BF.A"), "BF-A");

        assert_eq!(to_dot_share_class_symbol("BRK-B"), "BRK.B");
        assert_eq!(to_dot_share_class_symbol("BRK.B"), "BRK.B");
        assert_eq!(to_dot_share_class_symbol("BF-B"), "BF.B");
        assert_eq!(to_dot_share_class_symbol("AAPL"), "AAPL");

        // International exchange suffixes & crypto/index symbols MUST NOT be corrupted.
        for sym in [
            "7203.T", "VOD.L", "SHOP.V", "SAP.F", "NESN.S", "0700.HK", "RY.TO", "600519.SS",
            "000001.SZ", "BTC-USD", "BTC/USD", "^VIX", "ES=F",
        ] {
            assert_eq!(canonicalize_us_share_class_symbol(sym), sym);
            assert_eq!(to_dot_share_class_symbol(sym), sym);
        }
    }

    #[test]
    fn occ_option_parsing_and_share_class_matching() {
        let parsed = parse_occ_option_symbol("NVDA261218C00140000").unwrap();
        assert_eq!(parsed.underlying, "NVDA");
        assert_eq!(parsed.expiration, "2026-12-18");
        assert_eq!(parsed.option_type, "CALL");
        assert_eq!(parsed.strike.to_string(), "140");

        let brk_compact = parse_occ_option_symbol("BRKB261218C00450000").unwrap();
        assert_eq!(brk_compact.underlying, "BRKB");
        assert!(option_root_matches_equity("BRKB261218C00450000", "BRK.B"));
        assert!(option_root_matches_equity("BRKB261218C00450000", "BRK-B"));

        let brk_dotted = parse_occ_option_symbol("BRK.B261218P00425500").unwrap();
        assert_eq!(brk_dotted.underlying, "BRK-B");
        assert_eq!(brk_dotted.option_type, "PUT");
        assert_eq!(brk_dotted.strike.to_string(), "425.5");
        assert!(option_root_matches_equity("BRK.B261218P00425500", "BRK-B"));
        assert!(option_root_matches_equity("BRK.B261218P00425500", "BRK.B"));

        let formatted = format_occ_option_symbol(
            "BRK-B",
            "2026-12-18",
            "CALL",
            FixedDecimal::from_str_exact("450").unwrap(),
            true,
        )
        .unwrap();
        assert_eq!(formatted, "BRKB261218C00450000");

        // Invalid calendar date or zero strike rejected.
        assert!(parse_occ_option_symbol("NVDA260230C00140000").is_err());
        assert!(parse_occ_option_symbol("NVDA261218C00000000").is_err());
    }
}
