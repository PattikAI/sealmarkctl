//! Time helpers shared by the core and the CLI.
//!
//! All artifacts carry RFC 3339 UTC timestamps, so the wire format does not
//! drift with the caller's local clock.

use crate::error::{Error, Result};

/// Current time as an RFC 3339 UTC string (e.g. `2027-01-01T12:00:00Z`).
pub fn now_utc_rfc3339() -> Result<String> {
    use time::format_description::well_known::Rfc3339;
    let now = time::OffsetDateTime::now_utc();
    now.format(&Rfc3339)
        .map_err(|e| Error::Structure(format!("time: format: {e}")))
}

/// Render a Unix-seconds-since-1970-01-01T00:00:00Z timestamp as an RFC 3339
/// string (e.g. for rendering V4 key creation times). The value is allowed
/// to be any u32 (RFC 9580 5.5.2.2, 0..=2^32-1).
pub fn unix_to_rfc3339(secs: u64) -> Result<String> {
    use time::format_description::well_known::Rfc3339;
    let odt = time::OffsetDateTime::from_unix_timestamp(secs as i64)
        .map_err(|e| Error::Structure(format!("time: unix timestamp {secs}: {e}")))?;
    odt.format(&Rfc3339)
        .map_err(|e| Error::Structure(format!("time: format: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unix_to_rfc3339_renders_known_timestamp() {
        // 2021-10-15T09:32:19Z, the creation time of the gpg4win release key.
        let s = unix_to_rfc3339(1_634_290_339).unwrap();
        assert_eq!(s, "2021-10-15T09:32:19Z");
        // 0 = the epoch itself.
        assert_eq!(unix_to_rfc3339(0).unwrap(), "1970-01-01T00:00:00Z");
    }

    #[test]
    fn now_is_valid_rfc3339_utc() {
        let s = now_utc_rfc3339().unwrap();
        let parsed =
            time::OffsetDateTime::parse(&s, &time::format_description::well_known::Rfc3339)
                .unwrap();
        assert_eq!(parsed.offset(), time::UtcOffset::UTC);
    }
}
