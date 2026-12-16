//! The pages of a list: the limit and the opaque cursor (API-8).

use pqauth_codec::base64url;
use pqauth_core::AuthError;
use pqauth_types::{InvitationId, OrganizationId, Timestamp};

use crate::store::MemberPosition;
use crate::support::invalid;
use crate::types::Limit;

/// The count of items in a page when the client gives no limit (API-8).
const DEFAULT_LIMIT: u32 = 50;
/// The maximum count of items in a page (API-8).
const MAX_LIMIT: u32 = 200;

/// The last item of a page. The text form is the content of the cursor.
pub(crate) trait Position: Sized {
    fn to_text(&self) -> String;
    fn from_text(text: &str) -> Option<Self>;
}

impl Position for OrganizationId {
    fn to_text(&self) -> String {
        self.to_string()
    }

    fn from_text(text: &str) -> Option<Self> {
        text.parse().ok()
    }
}

impl Position for InvitationId {
    fn to_text(&self) -> String {
        self.to_string()
    }

    fn from_text(text: &str) -> Option<Self> {
        text.parse().ok()
    }
}

impl Position for MemberPosition {
    fn to_text(&self) -> String {
        format!("{}.{}", self.created_at.unix_micros(), self.user_id)
    }

    fn from_text(text: &str) -> Option<Self> {
        let (created_at, user_id) = text.split_once('.')?;
        let created_at = created_at.parse().ok()?;
        Some(Self {
            created_at: Timestamp::from_unix_micros(created_at).ok()?,
            user_id: user_id.parse().ok()?,
        })
    }
}

/// The limit and the start of one page.
pub(crate) struct Page<P> {
    limit: u32,
    pub(crate) after: Option<P>,
}

impl<P: Position> Page<P> {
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
        let position = |text: &str| {
            let text = String::from_utf8(base64url::decode(text).ok()?).ok()?;
            P::from_text(&text)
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
    pub(crate) fn cut<T>(
        &self,
        rows: &mut Vec<T>,
        position: impl FnOnce(&T) -> P,
    ) -> Option<String> {
        let limit = usize::try_from(self.limit).unwrap_or(usize::MAX);
        if rows.len() <= limit {
            return None;
        }
        rows.truncate(limit);
        let last = rows.last().map(position)?;
        Some(base64url::encode(last.to_text().as_bytes()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqauth_types::UserId;

    fn position(micros: i64) -> MemberPosition {
        MemberPosition {
            created_at: Timestamp::from_unix_micros(micros).unwrap(),
            user_id: UserId::new(Timestamp::from_unix_micros(0).unwrap(), [1; 10]).unwrap(),
        }
    }

    #[test]
    fn api_8_a_cursor_reads_back_to_the_last_item_of_the_page() {
        let limit = Limit(String::from("2"));
        let page = Page::<MemberPosition>::new(Some(&limit), None).unwrap();
        assert_eq!(page.rows(), 3);
        assert_eq!(page.after, None);
        let mut rows = vec![position(-5), position(7), position(8)];
        let cursor = page.cut(&mut rows, |row| *row).unwrap();
        assert_eq!(rows, [position(-5), position(7)]);
        let next = Page::<MemberPosition>::new(None, Some(&cursor)).unwrap();
        assert_eq!(next.after, Some(position(7)));
        assert_eq!(next.rows(), 51);
        assert_eq!(page.cut(&mut rows, |row| *row), None);
        assert_eq!(rows.len(), 2);
    }
}
