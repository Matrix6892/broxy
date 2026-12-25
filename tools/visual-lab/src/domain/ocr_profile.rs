//! Input quality only. Emitted PDF verification is independent of this choice.
use super::ocr_post::OcrGateConfig;
use crate::{Failure, Result};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum OcrProfile {
    #[default]
    Strict,
    DenseForm,
}

impl OcrProfile {
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "strict" => Ok(Self::Strict),
            "dense-form" => Ok(Self::DenseForm),
            _ => Err(Failure::Usage),
        }
    }

    #[must_use]
    pub fn gate(self) -> OcrGateConfig {
        match self {
            Self::Strict => OcrGateConfig::default(),
            Self::DenseForm => OcrGateConfig {
                min_median_conf: 0.78,
                min_line_conf: 0.0,
                min_char_conf: 0.0,
                max_low_conf_ratio: 1.0,
                min_sharpness: 35.0,
            },
        }
    }

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::DenseForm => "dense_form",
        }
    }
}
