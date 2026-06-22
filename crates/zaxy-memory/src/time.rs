//! ISO-8601 UTC timestamp formatting matching Zaxy's
//! `datetime.now(UTC).isoformat().replace("+00:00", "Z")`: microsecond
//! precision, a trailing `Z`, and the fractional part omitted when the
//! microsecond count is exactly zero.
//!
//! The timestamp is crate-internal — an event seals its own hash from its own
//! timestamp string, and a Zaxy reader re-canonicalizes from the *stored*
//! string — so the only hard requirement is that the output is valid ISO-8601
//! that `datetime.fromisoformat` accepts. We nonetheless mirror Python's
//! spelling so logs interleave indistinguishably.

use std::time::{SystemTime, UNIX_EPOCH};

/// Current UTC time as `YYYY-MM-DDTHH:MM:SS[.ffffff]Z`.
pub fn now_iso8601_utc() -> String {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    iso8601_utc(dur.as_secs() as i64, dur.subsec_micros())
}

fn iso8601_utc(unix_secs: i64, micros: u32) -> String {
    let days = unix_secs.div_euclid(86_400);
    let secs_of_day = unix_secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hh = secs_of_day / 3_600;
    let mm = (secs_of_day % 3_600) / 60;
    let ss = secs_of_day % 60;
    if micros == 0 {
        format!("{year:04}-{month:02}-{day:02}T{hh:02}:{mm:02}:{ss:02}Z")
    } else {
        format!("{year:04}-{month:02}-{day:02}T{hh:02}:{mm:02}:{ss:02}.{micros:06}Z")
    }
}

/// Howard Hinnant's `civil_from_days`: days since the Unix epoch →
/// `(year, month, day)` in the proleptic Gregorian calendar.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let month = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32; // [1, 12]
    (year + i64::from(month <= 2), month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_epoch_dates() {
        assert_eq!(iso8601_utc(0, 0), "1970-01-01T00:00:00Z");
        assert_eq!(iso8601_utc(0, 1), "1970-01-01T00:00:00.000001Z");
        // 2026-06-22T06:46:06.679384Z (matches the live Zaxy sample spelling).
        assert_eq!(
            iso8601_utc(1_782_110_766, 679_384),
            "2026-06-22T06:46:06.679384Z"
        );
    }

    #[test]
    fn leap_day() {
        // 2024-02-29T12:00:00Z = 1709208000.
        assert_eq!(iso8601_utc(1_709_208_000, 0), "2024-02-29T12:00:00Z");
    }

    #[test]
    fn output_parses_as_rfc3339_shape() {
        let ts = now_iso8601_utc();
        assert!(ts.ends_with('Z'));
        assert_eq!(&ts[4..5], "-");
        assert_eq!(&ts[10..11], "T");
    }
}
