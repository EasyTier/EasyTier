use derive_more::{Constructor, Deref};
use educe::Educe;
use optionize::Merge;
use serde::{Deserialize, Serialize};
use std::fmt::{Debug, Display};

#[derive(Educe, Debug, Clone, Constructor, Deref, Deserialize)]
#[educe(PartialEq(bound(Parsed: PartialEq)), Eq(bound(Parsed: Eq)))]
#[serde(try_from = "Raw")]
#[serde(bound = "Raw: Deserialize<'de>, <ConfigBase<Raw, Parsed> as TryFrom<Raw>>::Error: Display")]
pub struct ConfigBase<Raw, Parsed>
where
    ConfigBase<Raw, Parsed>: TryFrom<Raw>,
{
    #[deref]
    parsed: Parsed,
    #[educe(PartialEq(ignore))]
    raw: Raw,
}

impl<Raw, Parsed> Serialize for ConfigBase<Raw, Parsed>
where
    Raw: Serialize,
    ConfigBase<Raw, Parsed>: TryFrom<Raw, Error: Debug>,
{
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        self.raw.serialize(serializer)
    }
}

impl<Raw, Parsed> Default for ConfigBase<Raw, Parsed>
where
    Raw: Default,
    ConfigBase<Raw, Parsed>: TryFrom<Raw, Error: Debug>,
{
    fn default() -> Self {
        Raw::default().try_into().unwrap()
    }
}

impl<Raw, Parsed> ConfigBase<Raw, Parsed>
where
    ConfigBase<Raw, Parsed>: TryFrom<Raw>,
{
    pub fn raw(&self) -> &Raw {
        &self.raw
    }

    pub fn into_raw(self) -> Raw {
        self.raw
    }
}

impl<Raw, Parsed> ConfigBase<Raw, Parsed>
where
    Raw: Merge<Parsed>,
    ConfigBase<Raw, Parsed>: TryFrom<Raw>,
{
    /// Merges `patch` over the stored raw configuration and rebuilds the
    /// parsed values, so a rejected patch leaves `self` untouched.
    pub fn update(self, patch: Raw) -> Result<Self, <Self as TryFrom<Raw>>::Error> {
        let mut raw = self.into_raw();
        raw.merge(patch);
        raw.try_into()
    }
}
