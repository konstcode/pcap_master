//! Values decoded from fields of a protocol definition.

use std::fmt;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScalarValue {
    UInt(u64),
    Int(i64),
    Char(char),
    /// Trailing spaces removed.
    Text(String),
    /// `mantissa / 10^scale`.
    Decimal {
        mantissa: i128,
        scale: u8,
    },
    /// Nanoseconds since the Unix epoch.
    TimestampNs(u64),
}

impl fmt::Display for ScalarValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ScalarValue::UInt(v) | ScalarValue::TimestampNs(v) => write!(f, "{v}"),
            ScalarValue::Int(v) => write!(f, "{v}"),
            ScalarValue::Char(c) => write!(f, "{c}"),
            ScalarValue::Text(s) => f.write_str(s),
            ScalarValue::Decimal { mantissa, scale: 0 } => write!(f, "{mantissa}"),
            ScalarValue::Decimal { mantissa, scale } => {
                let scale = usize::from(*scale);
                // At least one digit before the point.
                let digits = format!("{:0>1$}", mantissa.unsigned_abs(), scale + 1);
                let (whole, fraction) = digits.split_at(digits.len() - scale);
                let sign = if *mantissa < 0 { "-" } else { "" };
                write!(f, "{sign}{whole}.{fraction}")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decimals() {
        let show = |mantissa, scale| ScalarValue::Decimal { mantissa, scale }.to_string();
        assert_eq!(show(715_000_000, 4), "71500.0000");
        assert_eq!(show(-5, 4), "-0.0005");
        assert_eq!(show(0, 2), "0.00");
        assert_eq!(show(42, 0), "42");
    }
}
