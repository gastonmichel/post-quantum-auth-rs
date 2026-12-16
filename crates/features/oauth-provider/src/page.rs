//! The pages of the two lists: the limit and the opaque cursor (API-8).

use core::fmt::Display;
use core::str::FromStr;

use pqauth_codec::base64url;
use pqauth_core::AuthError;

use crate::support::invalid;
use crate::types::Limit;

/// The count of items in a page when the client gives no limit (API-8).
const DEFAULT_LIMIT: u32 = 50;
/// The maximum count of items in a page (API-8).
const MAX_LIMIT: u32 = 200;

/// The limit and the start of one page of rows with identifiers of the type `I`.
pub(crate) struct Page<I> {
    limit: u32,
    pub(crate) after: Option<I>,
}

impl<I: FromStr + Display> Page<I> {
    /// Parses the query of the request.
    pub(crate) fn new(limit: Option<&Limit>, cursor: Option<&str>) -> Result<Self, AuthError> {
        let limit = match limit {
            None => DEFAULT_LIMIT,
            Some(Limit(text)) => {
                let limit = text.parse().map_err(|_| invalid("limit", "invalid"))?;
                if !(1..=MAX_LIMIT).contains(&limit) {
                    return Err(invalid("limit", "out_of_range"));
                }
                limit
            }
        };
        let position = |text: &str| -> Option<I> {
            let text = String::from_utf8(base64url::decode(text).ok()?).ok()?;
            text.parse().ok()
        };
        let after = cursor
            .map(|text| position(text).ok_or_else(|| invalid("cursor", "invalid")))
            .transpose()?;
        Ok(Self { limit, after })
    }

    /// The count of rows to read: one more than the page. The extra row shows if there is a
    /// next page.
    pub(crate) fn rows(&self) -> u32 {
        self.limit.saturating_add(1)
    }

    /// Removes the extra row, and gives the cursor of the next page.
    pub(crate) fn cut<T>(&self, rows: &mut Vec<T>, id: impl FnOnce(&T) -> I) -> Option<String> {
        let limit = usize::try_from(self.limit).unwrap_or(usize::MAX);
        if rows.len() <= limit {
            return None;
        }
        rows.truncate(limit);
        let last = rows.last().map(id)?;
        Some(base64url::encode(last.to_string().as_bytes()))
    }
}
