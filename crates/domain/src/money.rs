//! Integer minor-unit monetary value object preventing floating-point rounding bugs.

use std::{fmt, str::FromStr};

use serde::{Deserialize, Serialize};

use crate::error::DomainError;

/// Supported ISO 4217 currencies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Currency {
    /// New Taiwan Dollar (minor unit = 1 TWD).
    Twd,
    /// United States Dollar (minor unit = 1 cent).
    Usd,
}

impl Currency {
    /// Canonical uppercase currency code.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Twd => "TWD",
            Self::Usd => "USD",
        }
    }
}

impl fmt::Display for Currency {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Currency {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        if trimmed.eq_ignore_ascii_case("TWD") {
            Ok(Self::Twd)
        } else if trimmed.eq_ignore_ascii_case("USD") {
            Ok(Self::Usd)
        } else {
            Err(DomainError::InvalidMoney(format!(
                "unsupported currency '{}'",
                trimmed.to_ascii_uppercase()
            )))
        }
    }
}

#[derive(Deserialize)]
struct RawMoney {
    minor: i64,
    currency: Currency,
}

/// Non-negative monetary amount represented strictly in integer minor units.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawMoney")]
pub struct Money {
    minor: i64,
    currency: Currency,
}

impl TryFrom<RawMoney> for Money {
    type Error = DomainError;

    fn try_from(raw: RawMoney) -> Result<Self, Self::Error> {
        Self::new(raw.minor, raw.currency)
    }
}

impl Money {
    /// Constructs a new `Money` value, rejecting negative amounts.
    pub fn new(minor: i64, currency: Currency) -> Result<Self, DomainError> {
        if minor < 0 {
            return Err(DomainError::InvalidMoney(format!(
                "money amount cannot be negative: {minor}"
            )));
        }
        Ok(Self { minor, currency })
    }

    /// Zero amount in the given currency.
    pub const fn zero(currency: Currency) -> Self {
        Self { minor: 0, currency }
    }

    /// Returns the amount in integer minor units.
    pub const fn minor(self) -> i64 {
        self.minor
    }

    /// Returns the currency.
    pub const fn currency(self) -> Currency {
        self.currency
    }

    /// Returns `true` when the minor amount equals zero.
    pub const fn is_zero(self) -> bool {
        self.minor == 0
    }

    /// Adds two `Money` values of the same currency with overflow protection.
    pub fn checked_add(self, rhs: Self) -> Result<Self, DomainError> {
        self.ensure_same_currency(rhs)?;
        let sum = self
            .minor
            .checked_add(rhs.minor)
            .ok_or_else(|| DomainError::InvalidMoney("monetary addition overflow".to_owned()))?;
        Self::new(sum, self.currency)
    }

    /// Subtracts `rhs` from `self`, rejecting currency mismatches or negative results.
    pub fn checked_sub(self, rhs: Self) -> Result<Self, DomainError> {
        self.ensure_same_currency(rhs)?;
        let diff = self.minor.checked_sub(rhs.minor).ok_or_else(|| {
            DomainError::InvalidMoney("monetary subtraction underflow".to_owned())
        })?;
        if diff < 0 {
            return Err(DomainError::InvalidMoney(format!(
                "insufficient funds: {} {} < {} {}",
                self.currency, self.minor, rhs.currency, rhs.minor
            )));
        }
        Ok(Self {
            minor: diff,
            currency: self.currency,
        })
    }

    fn ensure_same_currency(self, other: Self) -> Result<(), DomainError> {
        if self.currency != other.currency {
            return Err(DomainError::InvalidMoney(format!(
                "currency mismatch: {} vs {}",
                self.currency, other.currency
            )));
        }
        Ok(())
    }
}

impl fmt::Display for Money {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.currency {
            Currency::Twd => write!(f, "TWD {}", self.minor),
            Currency::Usd => write!(f, "USD {}.{:02}", self.minor / 100, self.minor % 100),
        }
    }
}
