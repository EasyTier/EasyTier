use derive_more::{Deref, DerefMut, From, IntoIterator};
use prost::Message;
use sha2::{Digest, Sha256};

/// Generates a stable digest strictly within the lifecycle of the current process.
///
/// ⚠️ WARNING:
/// - This digest is ONLY guaranteed to be deterministic within a **single process and the exact same binary build**.
pub trait TransientDigest: Message {
    fn digest(&self) -> [u8; 32]
    where
        Self: Sized,
    {
        let buf = self.encode_to_vec();
        let mut hasher = Sha256::new();
        hasher.update(buf);
        hasher.finalize().into()
    }
}

impl<S: Message> TransientDigest for S {}

pub trait CollectionExt: IntoIterator + Sized {
    fn convert<T, C>(self) -> C
    where
        Self::Item: Into<T>,
        C: FromIterator<T>,
    {
        self.into_iter().map(Into::into).collect()
    }

    fn try_convert<T, C, E>(self) -> Result<C, E>
    where
        Self::Item: TryInto<T, Error = E>,
        C: FromIterator<T>,
    {
        self.into_iter().map(TryInto::try_into).collect()
    }
}

impl<I: IntoIterator> CollectionExt for I {}

/// A `Repeated*` protobuf message as its model: one entry per item.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Deref, DerefMut, From, IntoIterator)]
#[into_iterator(owned, ref, ref_mut)]
pub struct RepeatedMessageModel<Model> {
    pub items: Vec<Model>,
}

impl<Model> Default for RepeatedMessageModel<Model> {
    fn default() -> Self {
        Self { items: Vec::new() }
    }
}

impl<Model> FromIterator<Model> for RepeatedMessageModel<Model> {
    fn from_iter<T: IntoIterator<Item = Model>>(iter: T) -> Self {
        Self {
            items: iter.into_iter().collect(),
        }
    }
}

impl<Model> Extend<Model> for RepeatedMessageModel<Model> {
    fn extend<T: IntoIterator<Item = Model>>(&mut self, iter: T) {
        self.items.extend(iter);
    }
}
